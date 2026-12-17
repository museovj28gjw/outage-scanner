// outage-scanner v6 — P0-A: full Iran scan.
//
// Scans EVERY usable IP in a ranges file (data/iran-ranges.txt,
// ~10.8M IPs) in a deterministic pseudo-random order, with
// checkpoint/resume, streaming JSONL output (only alive hosts are
// stored) and a per-/24 summary. Stdlib only.
//
// Safety: runFullScan refuses to run unless Confirmed is true — the
// caller must have an explicit -all-ranges + -yes (CLI) or a double
// confirmation (menu). A full-country scan must run from the user's
// own server; a provider may file an abuse complaint.
//
// Memory: the generator never builds the IP list. Ranges are parsed
// once into a small set of disjoint intervals (a few thousand at
// most for iran-ranges.txt) plus a cumulative-count prefix array;
// Next() maps a permuted index to an IP by binary search. Target
// is < ~200MB for 10.8M IPs; in practice a few MB.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// Defaults for a full scan (conservative: a full-country scan is slow
// and loud by nature; the defaults keep it from hammering a network).
// ---------------------------------------------------------------------------

const (
	defaultFullScanRate     = 500 // checks/sec
	defaultFullScanWorkers  = 500
	maxFullScanWorkers      = 20000
	fullScanCheckpointEvery = 10 * time.Second
	fullScanProgressEvery   = 5 * time.Second
)

// fullScanOptions are the knobs for runFullScan. RangesFile defaults
// to data/iran-ranges.txt (resolved by the caller via cfg.dataDir);
// OutPrefix defaults to cfg.out ("results-full" if that is empty).
type fullScanOptions struct {
	RangesFile string // CIDR list file, e.g. data/iran-ranges.txt
	Seed       int64  // permutation seed; same seed + same ranges = same order
	Resume     bool   // continue from <out>.state.json
	Ports      []int  // ports to try per IP; nil/empty = [443]
	TLSVerify  bool   // on open 443, do one TLS handshake (tls-ok / tcp-only)
	Confirmed  bool   // explicit confirmation (-all-ranges + -yes, or menu); required
	Rate       int    // checks/sec; 0 = defaultFullScanRate
	Workers    int    // concurrent dials; 0 = defaultFullScanWorkers, capped at 20000
	OutPrefix  string // output prefix: <out>.jsonl, <out>.state.json, <out>-prefixes.json
}

// fullScanStats is what runFullScan reports at the end.
type fullScanStats struct {
	Total       int           `json:"total_ips"`
	Checked     int64         `json:"checked"`
	Open        int64         `json:"open"`
	Refused     int64         `json:"refused"`
	Timeout     int64         `json:"timeout"`
	Unreachable int64         `json:"unreachable"`
	LocalError  int64         `json:"local_error"`
	Closed      int64         `json:"closed"`
	Elapsed     time.Duration `json:"elapsed"`
	OutJSONL    string        `json:"out_jsonl"`
	PrefixFile  string        `json:"prefix_file"`
	StateFile   string        `json:"state_file"`
	Interrupted bool          `json:"interrupted"`
}

// ---------------------------------------------------------------------------
// Skip lists: built-in + data/exclude.txt
// ---------------------------------------------------------------------------

// builtinSkipCIDRs are never scanned, even if a ranges file lists
// them and even if data/exclude.txt is missing: private, loopback,
// link-local, CGNAT, documentation, multicast, reserved.
var builtinSkipCIDRs = []string{
	"0.0.0.0/8",       // "this" network / software scope
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // CGNAT
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // IETF protocol assignments (except 192.0.0.9/32 etc.)
	"192.0.2.0/24",    // TEST-NET-1 documentation
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // TEST-NET-2 documentation
	"203.0.113.0/24",  // TEST-NET-3 documentation
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved (incl. 255.255.255.255)
}

func parseCIDRList(cidrs []string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range cidrs {
		_, ipnet, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil || ipnet.IP.To4() == nil {
			continue
		}
		out = append(out, ipnet)
	}
	return out
}

func builtinSkipNets() []*net.IPNet { return parseCIDRList(builtinSkipCIDRs) }

// loadExcludeCIDRs reads one CIDR per line (# = comment, blank lines
// skipped). A missing file is NOT an error: the caller just uses the
// built-in skip list. A present but unparsable line is an error.
func loadExcludeCIDRs(path string) ([]*net.IPNet, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []*net.IPNet
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		// Allow a bare IP as a /32.
		if !strings.Contains(line, "/") {
			line += "/32"
		}
		_, ipnet, err := net.ParseCIDR(line)
		if err != nil {
			return nil, fmt.Errorf("bad CIDR %q in %s: %w", line, path, err)
		}
		if ipnet.IP.To4() == nil {
			continue // IPv6 exclusions are ignored (scanner is IPv4-only)
		}
		out = append(out, ipnet)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// loadSkipNets returns built-in + exclude-file nets. It looks for
// exclude.txt next to the ranges file first, then in dataDir.
func loadSkipNets(rangesFile, dataDir string) []*net.IPNet {
	nets := builtinSkipNets()
	var extra []*net.IPNet
	if rangesFile != "" {
		if n, err := loadExcludeCIDRs(filepath.Join(filepath.Dir(rangesFile), "exclude.txt")); err == nil && len(n) > 0 {
			extra = n
		}
	}
	if len(extra) == 0 && dataDir != "" {
		if n, err := loadExcludeCIDRs(filepath.Join(dataDir, "exclude.txt")); err == nil && len(n) > 0 {
			extra = n
		}
	}
	return append(nets, extra...)
}

func ipNetRange(n *net.IPNet) (lo, hi uint32) {
	ip := n.IP.To4()
	lo = binary.BigEndian.Uint32(ip)
	ones, bits := n.Mask.Size()
	hostBits := bits - ones
	if hostBits <= 0 {
		return lo, lo
	}
	if hostBits >= 32 {
		return 0, 0xFFFFFFFF
	}
	return lo, lo + (uint32(1)<<uint(hostBits) - 1)
}

// ---------------------------------------------------------------------------
// Lazy range set: disjoint usable intervals + cumulative counts.
// ---------------------------------------------------------------------------

// ipInterval is a contiguous run of usable (scannable) IPv4 addresses.
type ipInterval struct {
	start  uint32 // first IP, as a uint32
	length int    // number of IPs in the run
}

// rangeSet is the whole scannable space, as intervals. Total() is the
// number of usable IPs. ipAt(pos) maps a 0-based position to an IP
// by binary search over the cumulative counts — O(log intervals),
// no list is ever built.
type rangeSet struct {
	intervals []ipInterval
	cum       []int // cum[i] = IPs before intervals[i]
	total     int
}

func (s *rangeSet) Total() int { return s.total }

// hash fingerprints the exact scan space (intervals), so a resume with a
// changed ranges file is detected.
func (s *rangeSet) hash() string {
	h := fnv.New64a()
	var b [8]byte
	for _, iv := range s.intervals {
		binary.BigEndian.PutUint32(b[:4], iv.start)
		binary.BigEndian.PutUint32(b[4:], uint32(iv.length))
		h.Write(b[:])
	}
	return fmt.Sprintf("%016x", h.Sum64())
}

func (s *rangeSet) ipAt(pos int) string {
	// Binary search: largest i with cum[i] <= pos.
	i := sort.Search(len(s.cum), func(i int) bool { return s.cum[i] > pos }) - 1
	if i < 0 {
		i = 0
	}
	off := pos - s.cum[i]
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, s.intervals[i].start+uint32(off))
	return ip.String()
}

func (s *rangeSet) ipUintAt(pos int) uint32 {
	i := sort.Search(len(s.cum), func(i int) bool { return s.cum[i] > pos }) - 1
	if i < 0 {
		i = 0
	}
	return s.intervals[i].start + uint32(pos-s.cum[i])
}

// buildRangeSet parses a ranges file (one CIDR per line, # comments)
// into disjoint usable intervals: network/broadcast skipped per
// CIDR (count > 2), skipNets subtracted, overlapping/adjacent CIDRs
// merged so every IP appears exactly once.
func buildRangeSet(path string, skipNets []*net.IPNet) (*rangeSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	type span struct{ lo, hi uint32 }
	var spans []span
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(line)
		if err != nil {
			return nil, fmt.Errorf("bad CIDR %q in %s: %w", line, path, err)
		}
		if ipnet.IP.To4() == nil {
			return nil, fmt.Errorf("IPv6 CIDR %q not supported (scanner is IPv4-only)", line)
		}
		lo, hi := ipNetRange(ipnet)
		count := int(hi-lo) + 1
		if count > 2 {
			lo++ // skip network address
			hi-- // skip broadcast address
		}
		if lo <= hi {
			spans = append(spans, span{lo, hi})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(spans) == 0 {
		return nil, fmt.Errorf("no CIDRs in %s", path)
	}

	// Subtract every skip net from every span.
	for _, n := range skipNets {
		slo, shi := ipNetRange(n)
		var next []span
		for _, sp := range spans {
			if shi < sp.lo || slo > sp.hi {
				next = append(next, sp) // no overlap
				continue
			}
			if slo > sp.lo {
				next = append(next, span{sp.lo, slo - 1})
			}
			if shi < sp.hi {
				next = append(next, span{shi + 1, sp.hi})
			}
			// The overlapped middle is dropped.
		}
		spans = next
		if len(spans) == 0 {
			break
		}
	}

	// Sort and merge overlapping/adjacent spans (dedup).
	if len(spans) == 0 {
		return nil, fmt.Errorf("no usable IPs in %s (everything skipped/excluded)", path)
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].lo < spans[j].lo })
	merged := spans[:1]
	for _, sp := range spans[1:] {
		last := &merged[len(merged)-1]
		if sp.lo <= last.hi+1 {
			if sp.hi > last.hi {
				last.hi = sp.hi
			}
		} else {
			merged = append(merged, sp)
		}
	}

	set := &rangeSet{}
	for _, sp := range merged {
		length := int(sp.hi-sp.lo) + 1
		set.cum = append(set.cum, set.total)
		set.intervals = append(set.intervals, ipInterval{start: sp.lo, length: length})
		set.total += length
	}
	if set.total == 0 {
		return nil, fmt.Errorf("no usable IPs in %s (everything skipped/excluded)", path)
	}
	return set, nil
}

// ---------------------------------------------------------------------------
// Permutation: deterministic affine permutation over 0..n-1.
// permuteIndex(i, n, seed) = (a*i + b) mod n, with a coprime to n
// (so it is a true permutation) and a, b derived from the seed.
// Same seed + same n = same order; a different seed gives a
// different a/b and therefore a different order.
// ---------------------------------------------------------------------------

func gcd(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	if a < 0 {
		return -a
	}
	return a
}

// permVersion is stored in checkpoints. 1 = the old affine permutation
// (constant stride: neighbours in the order were always the same distance
// apart); 2 = Feistel with cycle-walking (B14).
const permVersion = 2

func mix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// permuteIndex maps i (0..n-1) to a unique position (0..n-1): a keyed
// Feistel network over the smallest even-width bit domain >= n, with
// cycle-walking to stay inside n. A true bijection, no constant stride.
func permuteIndex(i, n int, seed int64) int {
	if n <= 1 {
		return 0
	}
	h := 1
	for (uint64(1) << uint(2*h)) < uint64(n) {
		h++
	}
	mask := (uint64(1) << uint(h)) - 1
	key := mix64(uint64(seed) ^ 0xa5a5a5a5deadbeef)
	x := uint64(i)
	for {
		l, r := x>>uint(h), x&mask
		for round := uint64(0); round < 4; round++ {
			f := mix64(r^key^(round*0x9e3779b97f4a7c15)) & mask
			l, r = r, l^f
		}
		x = l<<uint(h) | r
		if x < uint64(n) {
			return int(x)
		}
	}
}

func permuteIndexV1(i, n int, seed int64) int {
	if n <= 1 {
		return 0
	}
	// Mix the seed so seeds 0, 1, 2, ... spread out.
	s := uint64(seed)
	s ^= s >> 33
	s *= 0xff51afd7ed558ccd
	s ^= s >> 33
	s *= 0xc4ceb9fe1a85ec53
	s ^= s >> 33
	if s == 0 {
		s = 0x9e3779b97f4a7c15
	}
	// a: odd, >= 3, coprime to n. Start from the mixed seed and
	// step by 2 until gcd(a, n) == 1 (a few steps at most: among
	// consecutive odd numbers one is coprime to any fixed n unless
	// n shares a small factor — stepping covers that).
	a := int(s%1000000007) | 1
	if a < 3 {
		a += 2
	}
	for gcd(a, n) != 1 {
		a += 2
	}
	b := int(s>>32) % n
	if b < 0 {
		b = -b
	}
	// (a*i + b) mod n, in int64: a can be ~1e9, i ~1e7, product ~1e16.
	return int((int64(a)*int64(i) + int64(b)) % int64(n))
}

// ---------------------------------------------------------------------------
// Generator: lazy, permuted iteration over the range set.
// ---------------------------------------------------------------------------

type fullScanGenerator struct {
	mu   sync.Mutex
	set  *rangeSet
	seed int64
	v1   bool // old affine permutation (only for resuming old checkpoints)
	next int  // number of IPs already yielded (= checkpoint index)
}

// newFullScanGenerator parses rangesFile once and returns a generator
// over its usable IPs in permuted order. excludeFile is the path of
// data/exclude.txt ("" = look next to rangesFile / in dataDir);
// a missing exclude file just means the built-in skip list.
func newFullScanGenerator(rangesFile, excludeFile string, dataDir string, seed int64) (*fullScanGenerator, error) {
	skip := builtinSkipNets()
	if excludeFile != "" {
		if n, err := loadExcludeCIDRs(excludeFile); err != nil {
			return nil, err
		} else {
			skip = append(skip, n...)
		}
	} else {
		// Fall back to the ranges-file dir / dataDir lookup.
		skip = loadSkipNets(rangesFile, dataDir)
	}
	set, err := buildRangeSet(rangesFile, skip)
	if err != nil {
		return nil, err
	}
	return &fullScanGenerator{set: set, seed: seed}, nil
}

// newFullScanGeneratorFromSet is the same generator over an already
// built set (used by tests to avoid temp files).
func newFullScanGeneratorFromSet(set *rangeSet, seed int64) *fullScanGenerator {
	return &fullScanGenerator{set: set, seed: seed}
}

// Next returns the next IP in permuted order. ok is false when the
// space is exhausted. It allocates only the one IP string it returns.
func (g *fullScanGenerator) Next() (ip string, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.next >= g.set.total {
		return "", false
	}
	var pos int
	if g.v1 {
		pos = permuteIndexV1(g.next, g.set.total, g.seed)
	} else {
		pos = permuteIndex(g.next, g.set.total, g.seed)
	}
	g.next++
	return g.set.ipAt(pos), true
}

// Total is the number of usable IPs in the whole space.
func (g *fullScanGenerator) Total() int { return g.set.total }

// Index is the number of IPs yielded so far — the checkpoint index.
// Resume seeks back to exactly this value.
func (g *fullScanGenerator) Index() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.next
}

// Seek jumps to a saved checkpoint index without generating the
// skipped IPs (the permuted position is computed from the index).
func (g *fullScanGenerator) Seek(index int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if index < 0 {
		index = 0
	}
	if index > g.set.total {
		index = g.set.total
	}
	g.next = index
}

// ---------------------------------------------------------------------------
// Precise TCP verdicts (does NOT touch checkTCP).
// ---------------------------------------------------------------------------

// dialTCPPrecise dials ip:port once and classifies the outcome:
// open / refused (ECONNREFUSED) / timeout (net.Error Timeout) /
// unreachable (EHOSTUNREACH / ENETUNREACH) / closed (any other error).
var dialTCPFn = dialTCPPrecise

// tlsVerifyFn is a seam so tests need no TLS server.
var tlsVerifyFn = tlsVerifyOnce

func dialTCPPrecise(ip string, port int, timeout time.Duration) (verdict string, latencyMs int64) {
	start := time.Now()
	var conn net.Conn
	err := retryLocal(func() error {
		var e error
		conn, e = net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), timeout)
		return e
	})
	latencyMs = time.Since(start).Milliseconds()
	if err == nil {
		conn.Close()
		return "open", latencyMs
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "refused", latencyMs
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout", latencyMs
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return "unreachable", latencyMs
	}
	if isLocalErr(err) {
		return "local-error", latencyMs
	}
	return "closed", latencyMs
}

// tlsVerifyOnce does one TLS handshake on an already-open ip:443 and
// reports "tls-ok" (handshake completed) or "tcp-only" (it did not).
// InsecureSkipVerify: we only care that TLS answers, not whose cert.
func tlsVerifyOnce(ip string, port int, timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    &tls.Config{InsecureSkipVerify: true, ServerName: ip}, //nolint:gosec
	}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return "tcp-only"
	}
	conn.Close()
	return "tls-ok"
}

// ---------------------------------------------------------------------------
// Checkpoint + per-/24 prefix summary
// ---------------------------------------------------------------------------

// fullScanCheckpoint is the resume state, saved as <out>.state.json.
// Exactly the fields the spec names — nothing else is needed to
// resume (closed = checked - open - refused - timeout - unreachable).
type fullScanCheckpoint struct {
	Seed        int64  `json:"seed"`
	Index       int    `json:"index"`
	Checked     int64  `json:"checked"`
	Open        int64  `json:"open"`
	Refused     int64  `json:"refused"`
	Timeout     int64  `json:"timeout"`
	Unreachable int64  `json:"unreachable"`
	Started     string `json:"started"` // RFC3339, when this scan first started
	// v7 fingerprint (B5): resume refuses when any of these differ.
	Version    int    `json:"version,omitempty"`
	LocalError int64  `json:"local_error,omitempty"`
	Total      int    `json:"total,omitempty"`
	RangesHash string `json:"ranges_hash,omitempty"`
	Ports      string `json:"ports,omitempty"` // "443,80" (a string keeps the struct comparable)
	TLSVerify  bool   `json:"tls_verify,omitempty"`
	JSONLBytes int64  `json:"jsonl_bytes,omitempty"`
	Perm       int    `json:"perm,omitempty"`
}

func saveFullScanCheckpoint(path string, cp fullScanCheckpoint) error {
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadFullScanCheckpoint(path string) (fullScanCheckpoint, error) {
	var cp fullScanCheckpoint
	data, err := os.ReadFile(path)
	if err != nil {
		return cp, err
	}
	if err := json.Unmarshal(data, &cp); err != nil {
		return cp, err
	}
	return cp, nil
}

// prefixCounts holds the per-/24 counters. Sampled = checks done in
// that /24 (IP x port); Open/Refused are the alive verdicts there.
type prefixCounts struct {
	Open    int64 `json:"open"`
	Refused int64 `json:"refused"`
	Sampled int64 `json:"sampled"`
}

type prefixSummaryEntry struct {
	Prefix  string `json:"prefix"`
	Open    int64  `json:"open"`
	Refused int64  `json:"refused"`
	Sampled int64  `json:"sampled"`
}

func prefixOf(ip string) string {
	if i := strings.LastIndex(ip, "."); i > 0 {
		return ip[:i] + ".0/24"
	}
	return ip + "/24"
}

// writePrefixSummary writes the per-/24 counts sorted by prefix
// (numerically, by the /24 base address) to <out>-prefixes.json.
func writePrefixSummary(path string, counts map[string]*prefixCounts) error {
	entries := make([]prefixSummaryEntry, 0, len(counts))
	for p, c := range counts {
		entries = append(entries, prefixSummaryEntry{Prefix: p, Open: c.Open, Refused: c.Refused, Sampled: c.Sampled})
	}
	sort.Slice(entries, func(i, j int) bool {
		return prefixUint(entries[i].Prefix) < prefixUint(entries[j].Prefix)
	})
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func prefixUint(prefix string) uint32 {
	ipStr := strings.TrimSuffix(prefix, "/24")
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip.To4())
}

// ---------------------------------------------------------------------------
// Streaming JSONL writer (only alive hosts: open + refused).
// ---------------------------------------------------------------------------

type jsonlWriter struct {
	mu sync.Mutex
	f  *os.File
	w  *bufio.Writer
}

func newJSONLWriter(path string) (*jsonlWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}
	return &jsonlWriter{f: f, w: bufio.NewWriterSize(f, 64*1024)}, nil
}

func (jw *jsonlWriter) WriteResult(r Result) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	jw.mu.Lock()
	defer jw.mu.Unlock()
	if _, err := jw.w.Write(data); err != nil {
		return err
	}
	return jw.w.WriteByte('\n')
}

func (jw *jsonlWriter) Flush() error {
	jw.mu.Lock()
	defer jw.mu.Unlock()
	return jw.w.Flush()
}

// Size flushes and returns the file size = bytes of committed lines.
func (jw *jsonlWriter) Size() int64 {
	jw.mu.Lock()
	defer jw.mu.Unlock()
	_ = jw.w.Flush()
	if st, err := jw.f.Stat(); err == nil {
		return st.Size()
	}
	return -1
}

func (jw *jsonlWriter) Close() error {
	_ = jw.Flush()
	return jw.f.Close()
}

// ---------------------------------------------------------------------------
// Runner state shared between the collector and the checkpoint saver.
// ---------------------------------------------------------------------------

type fullScanProgress struct {
	mu          sync.Mutex
	checkpoint  fullScanCheckpoint
	prefixes    map[string]*prefixCounts
	startedAt   time.Time
	totalIPs    int
	totalChecks int64
}

func (p *fullScanProgress) snapshot() (fullScanCheckpoint, map[string]*prefixCounts) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cp := p.checkpoint
	out := make(map[string]*prefixCounts, len(p.prefixes))
	for k, v := range p.prefixes {
		c := *v
		out[k] = &c
	}
	return cp, out
}

func (p *fullScanProgress) addResult(r Result, verdict string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checkpoint.Checked++
	switch verdict {
	case "open":
		p.checkpoint.Open++
	case "refused":
		p.checkpoint.Refused++
	case "timeout":
		p.checkpoint.Timeout++
	case "unreachable":
		p.checkpoint.Unreachable++
	case "local-error":
		p.checkpoint.LocalError++
	}
	pc := p.prefixes[prefixOf(r.IP)]
	if pc == nil {
		pc = &prefixCounts{}
		p.prefixes[prefixOf(r.IP)] = pc
	}
	pc.Sampled++
	switch verdict {
	case "open":
		pc.Open++
	case "refused":
		pc.Refused++
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// nofileTarget decides the new (soft, hard) limits. B3: the soft limit
// never goes above the hard limit unless we are allowed to raise the
// hard limit too; it never lowers anything.
func nofileTarget(curSoft, curHard uint64, workers int, canRaiseHard bool) (soft, hard uint64) {
	want := uint64(workers + 4096)
	if want < 16384 {
		want = 16384
	}
	soft, hard = curSoft, curHard
	if curSoft >= want {
		return
	}
	if want <= curHard {
		return want, curHard
	}
	if canRaiseHard {
		return want, want
	}
	return curHard, curHard // best we can do: soft = hard
}

// raiseNofile raises the open-file limit as far as it is allowed and
// returns the soft limit that is really in force afterwards (0 = unknown).
func raiseNofile(workers int) uint64 {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0
	}
	soft, hard := nofileTarget(rl.Cur, rl.Max, workers, syscall.Geteuid() == 0)
	if soft != rl.Cur || hard != rl.Max {
		n := syscall.Rlimit{Cur: soft, Max: hard}
		if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &n) != nil {
			// raising the hard limit failed: fall back to soft = old hard
			n = syscall.Rlimit{Cur: rl.Max, Max: rl.Max}
			_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &n)
		}
	}
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl) != nil {
		return 0
	}
	return rl.Cur
}

// capWorkers lowers the requested worker count so the process cannot run
// out of file descriptors (soft limit minus a safety margin).
func capWorkers(workers int) int {
	soft := raiseNofile(workers)
	if soft == 0 {
		return workers
	}
	max := int(soft) - 96
	if max < 8 {
		max = 8
	}
	if workers > max {
		fmt.Println(fa(fmt.Sprintf("توجه: سقف فایل باز این دستگاه %d است؛ تعداد کارگرها از %d به %d کم شد.", soft, workers, max)))
		return max
	}
	return workers
}

func formatFullScanDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d ثانیه", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%d دقیقه", int(d.Minutes()))
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	return fmt.Sprintf("%d ساعت و %d دقیقه", h, m)
}

const fullScanWarning = `هشدار: این اسکن همه‌ی رنج‌های ایران را اسکن می‌کند (حدود ۱۰٫۸ میلیون IP).
- فقط از سرور خودت اجرا کن — نه از کامپیوتر شخصی و نه از شبکه‌ای که مال تو نیست.
- ارائه‌دهنده‌ی سرور (هاست) ممکن است به‌خاطر حجم اسکن، شکایت abuse بفرستد یا سرور را ببندد.
- بدون اجازه‌ی صریح، ادامه نده.`

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

// runFullScan scans every usable IP in opts.RangesFile (permuted by
// seed) on opts.Ports. It requires opts.Confirmed; without it, it
// prints the Persian warning above and returns an error without
// scanning anything. Every Result it writes has Mode "tcp" and the
// scan tag from cfg; vantage/ts stamping is the coordinator's job
// (this runner does not add those fields).
func runFullScan(cfg scanConfig, opts fullScanOptions) (fullScanStats, error) {
	var stats fullScanStats
	if !opts.Confirmed {
		fmt.Fprintln(os.Stderr, fa(fullScanWarning))
		return stats, fmt.Errorf("اسکن کامل ایران بدون تأیید صریح انجام نمی‌شود: -all-ranges و -yes را با هم بده، یا در منو دو بار تأیید کن")
	}

	rangesFile := opts.RangesFile
	if rangesFile == "" {
		rangesFile = dataPath(cfg.dataDir, "iran-ranges.txt")
	}
	ports := opts.Ports
	if len(ports) == 0 {
		ports = []int{443}
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return stats, fmt.Errorf("پورت نامعتبر: %d", p)
		}
	}
	rate := opts.Rate
	if rate <= 0 {
		rate = cfg.rate
	}
	if rate <= 0 {
		rate = defaultFullScanRate
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = cfg.workers
	}
	if workers <= 0 {
		workers = defaultFullScanWorkers
	}
	if workers > maxFullScanWorkers {
		workers = maxFullScanWorkers
	}
	out := strings.TrimSpace(opts.OutPrefix)
	if out == "" {
		out = strings.TrimSpace(cfg.out)
	}
	if out == "" {
		out = "results-full"
	}
	out = strings.TrimSuffix(out, ".json")
	jsonlPath := out + ".jsonl"
	statePath := out + ".state.json"
	prefixPath := out + "-prefixes.json"
	stats.OutJSONL = jsonlPath
	stats.StateFile = statePath
	stats.PrefixFile = prefixPath

	seed := opts.Seed
	startIndex := 0
	started := time.Now().UTC().Format(time.RFC3339)
	var resumeCP fullScanCheckpoint
	resuming := false
	perm := permVersion
	if opts.Resume {
		cp, err := loadFullScanCheckpoint(statePath)
		if err != nil {
			return stats, fmt.Errorf("نمی‌توانم از %s ادامه بدهم: %v", statePath, err)
		}
		resumeCP = cp
		seed = cp.Seed
		startIndex = cp.Index
		started = cp.Started
		resuming = true
		if cp.Version == 0 {
			perm = 1
			fmt.Println(fa("هشدار: این چک‌پوینت قدیمی است (بدون اثر انگشت)؛ ادامه می‌دهم ولی ممکن است چند خط تکراری در فایل jsonl بماند."))
		} else if cp.Perm != 0 {
			perm = cp.Perm
		}
	}

	if !opts.Resume {
		for _, p := range []string{statePath, jsonlPath} {
			if _, err := os.Stat(p); err == nil {
				return stats, fmt.Errorf("این نام قبلاً استفاده شده (%s)؛ -resume بده یا نام دیگری انتخاب کن", p)
			}
		}
	}
	workers = capWorkers(workers)

	gen, err := newFullScanGenerator(rangesFile, "", cfg.dataDir, seed)
	if err != nil {
		return stats, err
	}
	gen.v1 = perm == 1
	totalIPs := gen.Total()
	rangesHash := gen.set.hash()
	if resuming && resumeCP.Version >= 2 {
		switch {
		case resumeCP.Total != totalIPs || resumeCP.RangesHash != rangesHash:
			return stats, fmt.Errorf("فایل رنج‌ها از وقت چک‌پوینت عوض شده؛ نمی‌شود ادامه داد (با نام جدید از اول شروع کن)")
		case resumeCP.Ports != portsKey(ports):
			return stats, fmt.Errorf("پورت‌ها با چک‌پوینت فرق دارد (قبلاً %s)؛ ادامه ممکن نیست", resumeCP.Ports)
		case resumeCP.TLSVerify != opts.TLSVerify:
			return stats, fmt.Errorf("گزینه‌ی tls-verify با چک‌پوینت فرق دارد؛ ادامه ممکن نیست")
		}
	}
	if startIndex < 0 || startIndex > totalIPs {
		return stats, fmt.Errorf("چک‌پوینت خراب است (index=%d)", startIndex)
	}
	gen.Seek(startIndex)
	totalChecks := int64(totalIPs) * int64(len(ports))
	stats.Total = totalIPs
	if totalIPs == 0 {
		return stats, fmt.Errorf("no usable IPs in %s", rangesFile)
	}
	if resuming && resumeCP.Version >= 2 {
		// Drop any lines written after the checkpoint: they will be
		// re-checked, so keeping them would duplicate.
		st, serr := os.Stat(jsonlPath)
		switch {
		case serr != nil && resumeCP.JSONLBytes > 0:
			return stats, fmt.Errorf("فایل %s نیست؛ نمی‌شود ادامه داد", jsonlPath)
		case serr == nil && st.Size() < resumeCP.JSONLBytes:
			return stats, fmt.Errorf("فایل %s کوتاه‌تر از چک‌پوینت است (خراب شده)", jsonlPath)
		case serr == nil:
			if terr := os.Truncate(jsonlPath, resumeCP.JSONLBytes); terr != nil {
				return stats, terr
			}
		}
	}

	est := time.Duration(0)
	if rate > 0 {
		est = time.Duration(totalChecks/int64(rate)) * time.Second
	}
	fmt.Print(fa(fmt.Sprintf("اسکن کامل ایران: %d IP × %d پورت = %d بررسی\n", totalIPs, len(ports), totalChecks)))
	fmt.Printf("seed=%d workers=%d rate=%d/s timeout=%s tls-verify=%v\n", seed, workers, rate, cfg.timeout, opts.TLSVerify)
	if resuming {
		fmt.Print(fa(fmt.Sprintf("ادامه از چک‌پوینت: index=%d checked=%d open=%d refused=%d\n",
			resumeCP.Index, resumeCP.Checked, resumeCP.Open, resumeCP.Refused)))
	}
	fmt.Print(fa(fmt.Sprintf("تخمین زمان: حدود %s (با نرخ %d بررسی در ثانیه)\n", formatFullScanDuration(est), rate)))
	if opts.TLSVerify {
		fmt.Println(fa("توجه: TLS فقط روی پورت 443 باز بررسی می‌شود."))
	}

	jw, err := newJSONLWriter(jsonlPath)
	if err != nil {
		return stats, err
	}

	prog := &fullScanProgress{
		checkpoint: fullScanCheckpoint{
			Seed: seed, Index: startIndex, Started: started,
		},
		prefixes:    make(map[string]*prefixCounts),
		startedAt:   time.Now(),
		totalIPs:    totalIPs,
		totalChecks: totalChecks,
	}
	if resuming {
		if data, err := os.ReadFile(prefixPath); err == nil {
			var old []prefixSummaryEntry
			if json.Unmarshal(data, &old) == nil {
				for _, e := range old {
					prog.prefixes[e.Prefix] = &prefixCounts{Open: e.Open, Refused: e.Refused, Sampled: e.Sampled}
				}
			}
		}
		prog.checkpoint.Checked = resumeCP.Checked
		prog.checkpoint.Open = resumeCP.Open
		prog.checkpoint.Refused = resumeCP.Refused
		prog.checkpoint.Timeout = resumeCP.Timeout
		prog.checkpoint.Unreachable = resumeCP.Unreachable
		prog.checkpoint.LocalError = resumeCP.LocalError
	}

	// Ctrl+C / SIGTERM cancels this context. Nothing calls os.Exit from a
	// goroutine any more: the runner drains, saves and returns
	// stats.Interrupted, and the caller decides how to exit.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// commitMu makes "counts + JSONL bytes + index" one consistent unit.
	var commitMu sync.Mutex
	committed := 0 // IPs (all ports done) committed so far, in order
	saveNow := func() {
		commitMu.Lock()
		defer commitMu.Unlock()
		cp, prefixes := prog.snapshot()
		cp.Index = startIndex + committed
		cp.Version, cp.Perm = 2, perm
		cp.Total, cp.RangesHash, cp.Ports, cp.TLSVerify = totalIPs, rangesHash, portsKey(ports), opts.TLSVerify
		cp.JSONLBytes = jw.Size()
		if err := saveFullScanCheckpoint(statePath, cp); err != nil {
			fmt.Fprint(os.Stderr, fa(fmt.Sprintf("هشدار: نتوانستم چک‌پوینت را بنویسم: %v\n", err)))
		}
		if err := writePrefixSummary(prefixPath, prefixes); err != nil {
			fmt.Fprint(os.Stderr, fa(fmt.Sprintf("هشدار: نتوانستم خلاصه‌ی /24 را بنویسم: %v\n", err)))
		}
	}
	stopSaving := make(chan struct{})
	var bg sync.WaitGroup
	bg.Add(2)
	go func() {
		defer bg.Done()
		t := time.NewTicker(fullScanCheckpointEvery)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				saveNow()
			case <-stopSaving:
				return
			}
		}
	}()
	go func() {
		defer bg.Done()
		t := time.NewTicker(fullScanProgressEvery)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				cp, _ := prog.snapshot()
				elapsed := time.Since(prog.startedAt).Seconds()
				rateMeasured := 0.0
				if elapsed > 0 {
					rateMeasured = float64(cp.Checked-resumeCP.Checked) / elapsed
				}
				eta := "—"
				if rateMeasured > 0 && totalChecks > cp.Checked {
					eta = formatFullScanDuration(time.Duration(float64(totalChecks-cp.Checked)/rateMeasured) * time.Second)
				}
				line := fmt.Sprintf("... %d/%d بررسی (%.1f%%) — %d باز، %d refused — %.0f/s — مانده: %s",
					cp.Checked, totalChecks, 100*float64(cp.Checked)/float64(totalChecks),
					cp.Open, cp.Refused, rateMeasured, eta)
				if cp.LocalError > 0 {
					line += fmt.Sprintf(" — خطای محلی: %d", cp.LocalError)
				}
				printStatus(fa(line))
			case <-stopSaving:
				return
			}
		}
	}()

	type fullJob struct {
		ip   string
		port int
		seq  int
	}
	type fullResult struct {
		res     Result
		verdict string
		seq     int
	}
	jobsCh := make(chan fullJob, 1024)
	resultsCh := make(chan fullResult, 1024)
	gate := newAdaptiveGate(workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobsCh {
				if ctx.Err() != nil {
					continue // cancelled: drop queued work
				}
				gate.acquire()
				verdict, lat := dialTCPFn(j.ip, j.port, cfg.timeout)
				r := Result{IP: j.ip, Port: j.port, LatencyMs: lat, Mode: "tcp", Tag: cfg.tag, Vantage: cfg.vantage, TS: started}
				r.Verdict = verdict
				if verdict == "open" {
					r.Open = true
					if opts.TLSVerify && j.port == 443 {
						r.Verdict = tlsVerifyFn(j.ip, j.port, cfg.timeout)
					}
				}
				gate.report(verdict == "local-error")
				gate.release()
				resultsCh <- fullResult{res: r, verdict: verdict, seq: j.seq}
			}
		}()
	}

	tick, stopTick := rateTicker(scanConfig{rate: rate})
	go func() {
		defer stopTick()
		defer close(jobsCh)
		for seq := 0; ; seq++ {
			if ctx.Err() != nil {
				return
			}
			ip, ok := gen.Next()
			if !ok {
				return
			}
			for _, p := range ports {
				if tick != nil {
					select {
					case <-tick:
					case <-ctx.Done():
						return
					}
				}
				select {
				case jobsCh <- fullJob{ip: ip, port: p, seq: seq}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	// Collector with a completion watermark (B5): an IP is committed
	// (counted, written, checkpointed) only when ALL its ports are done
	// AND every earlier IP is committed. So the checkpoint index never
	// jumps over an unfinished IP and a resume has no gaps or duplicates.
	type seqState struct {
		remaining int
		results   []fullResult
	}
	pending := map[int]*seqState{}
	startedAt := time.Now()
	for fr := range resultsCh {
		st := pending[fr.seq]
		if st == nil {
			st = &seqState{remaining: len(ports)}
			pending[fr.seq] = st
		}
		st.results = append(st.results, fr)
		st.remaining--
		commitMu.Lock()
		for {
			nx := pending[committed]
			if nx == nil || nx.remaining > 0 {
				break
			}
			for _, r := range nx.results {
				prog.addResult(r.res, r.verdict)
				// Only alive hosts (open + refused) are stored.
				if r.verdict == "open" || r.verdict == "refused" {
					if err := jw.WriteResult(r.res); err != nil {
						fmt.Fprint(os.Stderr, fa(fmt.Sprintf("هشدار: نتوانستم نتیجه را بنویسم: %v\n", err)))
					}
				}
			}
			delete(pending, committed)
			committed++
		}
		commitMu.Unlock()
	}
	elapsed := time.Since(startedAt)
	close(stopSaving)
	bg.Wait()
	endStatus()
	interrupted := ctx.Err() != nil
	saveNow()
	_ = jw.Close()
	if interrupted {
		markInterrupted()
		stats.Interrupted = true
	}

	cp, _ := prog.snapshot()
	stats.Checked = cp.Checked
	stats.Open = cp.Open
	stats.Refused = cp.Refused
	stats.Timeout = cp.Timeout
	stats.Unreachable = cp.Unreachable
	stats.LocalError = cp.LocalError
	stats.Closed = cp.Checked - cp.Open - cp.Refused - cp.Timeout - cp.Unreachable - cp.LocalError
	stats.Elapsed = elapsed
	head := "\nتمام شد"
	if interrupted {
		head = "\nقطع شد — چک‌پوینت ذخیره شد؛ با -resume ادامه بده"
	}
	fmt.Print(fa(fmt.Sprintf("%s: %d بررسی، %d باز، %d refused، %d timeout، %d unreachable، %d closed، %d خطای محلی — در %s\n",
		head, stats.Checked, stats.Open, stats.Refused, stats.Timeout, stats.Unreachable, stats.Closed, stats.LocalError,
		formatFullScanDuration(elapsed))))
	if stats.LocalError > 0 {
		fmt.Println(fa("توجه: «خطای محلی» یعنی محدودیت سوکت روی همین دستگاه؛ این‌ها بسته/مسدود حساب نشده‌اند (می‌شود دوباره اجرا کرد)."))
	}
	fmt.Print(fa(fmt.Sprintf("زنده‌ها در %s — خلاصه‌ی /24 در %s — چک‌پوینت در %s\n", jsonlPath, prefixPath, statePath)))
	fmt.Println(fa("یادآوری: IPای که از بیرون جواب می‌دهد فقط «کاندید» است — اثبات نهایی دسترسی از داخل همان شبکه لازم است."))
	return stats, nil
}

func portsKey(ports []int) string {
	p := make([]string, len(ports))
	for i, v := range ports {
		p[i] = strconv.Itoa(v)
	}
	return strings.Join(p, ",")
}
