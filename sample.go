package main

// sample.go — fair sampling of CIDR files (feature 1: IP test).
//
// Two rules decide everything here:
//
//  1. Fair across ranges: every CIDR (Iran) or every provider (foreign)
//     gets a share, so a few huge or tiny entries never swallow the sample.
//  2. No edge bias: with shuffle on, hosts are picked at RANDOM inside a
//     range. Taking only .1/.254 (the two ends) mostly hits routers and
//     gateways, which answer differently from real servers.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	mrand "math/rand"
	"net"
	"os"
	"regexp"
	"strings"
	"time"
)

// hostPicker hands out the usable hosts of one CIDR in random order,
// each at most once (sparse Fisher–Yates: O(1) per pick, memory only
// for the picks made, so a /8 costs nothing until used).
type hostPicker struct {
	first  int64 // first usable address (as a number)
	usable int64 // how many usable hosts the CIDR has
	n      int64 // how many were handed out
	moved  map[int64]int64
	dead   bool // foreign sampling: nothing left to give
}

func newHostPicker(cidr string) (*hostPicker, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	ip4 := ipnet.IP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("IPv6 CIDR %q not supported (scanner is IPv4-only)", cidr)
	}
	ones, bits := ipnet.Mask.Size()
	count := int64(1) << uint(bits-ones)
	base := int64(binary.BigEndian.Uint32(ip4))
	p := &hostPicker{first: base, usable: count}
	if count > 2 { // skip network + broadcast, like cidrIPs
		p.first++
		p.usable -= 2
	}
	return p, nil
}

func (p *hostPicker) at(k int64) int64 {
	if v, ok := p.moved[k]; ok {
		return v
	}
	return k
}

// next returns a random host not handed out before; false when none is left.
func (p *hostPicker) next(rng *mrand.Rand) (string, bool) {
	if p.n >= p.usable {
		return "", false
	}
	if p.moved == nil {
		p.moved = map[int64]int64{}
	}
	j := p.n + rng.Int63n(p.usable-p.n)
	vj := p.at(j)
	p.moved[j] = p.at(p.n)
	p.n++
	delete(p.moved, p.n-1) // slot n-1 is used up
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, uint32(p.first+vj))
	return ip.String(), true
}

// readCIDRLines reads the plain CIDRs of a ranges file (# = comment).
func readCIDRLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var cidrs []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, _, err := net.ParseCIDR(line); err != nil {
			return nil, fmt.Errorf("bad CIDR %q in %s", line, path)
		}
		cidrs = append(cidrs, line)
	}
	return cidrs, sc.Err()
}

// sampleRanges takes up to maxIPs IPs from a file of CIDRs, STRATIFIED:
// every range gets a fair share instead of the first ranges swallowing
// the whole sample. The full Iran file holds ~10.8 million IPs — this
// never takes all of it.
//
//   - shuffle=false: deterministic, from both ends of each range
//     (cidrIPs is prefix-stable: lo,hi,lo+1,hi-1,...).
//   - shuffle=true: ranges in random order AND random hosts inside each
//     range (no edge bias), output mixed.
func sampleRanges(path string, maxIPs int, shuffle bool) ([]string, error) {
	return sampleRangesSeed(path, maxIPs, shuffle, time.Now().UnixNano())
}

func sampleRangesSeed(path string, maxIPs int, shuffle bool, seed int64) ([]string, error) {
	cidrs, err := readCIDRLines(path)
	if err != nil {
		return nil, err
	}
	if maxIPs <= 0 {
		return nil, fmt.Errorf("-max-ips must be positive")
	}
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("no CIDRs in %s", path)
	}
	rng := mrand.New(mrand.NewSource(seed))
	if shuffle {
		rng.Shuffle(len(cidrs), func(i, j int) { cidrs[i], cidrs[j] = cidrs[j], cidrs[i] })
	}
	pickers := make([]*hostPicker, len(cidrs))
	taken := make([]int, len(cidrs))
	usable := make([]int, len(cidrs))
	for i, c := range cidrs {
		p, err := newHostPicker(c)
		if err != nil {
			return nil, err
		}
		pickers[i] = p
		u := p.usable
		if u > int64(maxIPs) {
			u = int64(maxIPs) // never need more than maxIPs from one range
		}
		usable[i] = int(u)
	}
	// take gives n MORE IPs from range i.
	take := func(i, n int) ([]string, error) {
		if n > usable[i]-taken[i] {
			n = usable[i] - taken[i]
		}
		if n <= 0 {
			return nil, nil
		}
		if shuffle {
			got := make([]string, 0, n)
			for len(got) < n {
				ip, ok := pickers[i].next(rng)
				if !ok {
					break
				}
				got = append(got, ip)
			}
			taken[i] += len(got)
			return got, nil
		}
		ips, err := cidrIPs(cidrs[i], taken[i]+n)
		if err != nil {
			return nil, err
		}
		got := ips[taken[i]:]
		taken[i] = len(ips)
		return got, nil
	}

	var out []string
	// Pass 1: a fair quota from every range.
	quota := maxIPs / len(cidrs)
	if quota < 1 {
		quota = 1
	}
	for i := range cidrs {
		if len(out) >= maxIPs {
			break
		}
		n := quota
		if n > maxIPs-len(out) {
			n = maxIPs - len(out)
		}
		got, err := take(i, n)
		if err != nil {
			return nil, err
		}
		out = append(out, got...)
	}
	// Pass 2+: ranges with spare room share the rest, in equal slices
	// (not one IP per round, which was quadratic for a few huge ranges).
	for len(out) < maxIPs {
		live := 0
		for i := range cidrs {
			if taken[i] < usable[i] {
				live++
			}
		}
		if live == 0 {
			break
		}
		slice := (maxIPs - len(out) + live - 1) / live
		progress := false
		for i := range cidrs {
			if len(out) >= maxIPs {
				break
			}
			n := slice
			if n > maxIPs-len(out) {
				n = maxIPs - len(out)
			}
			got, err := take(i, n)
			if err != nil {
				return nil, err
			}
			if len(got) > 0 {
				progress = true
			}
			out = append(out, got...)
		}
		if !progress {
			break
		}
	}
	if shuffle {
		rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Foreign ranges: fair per PROVIDER
// ---------------------------------------------------------------------------

type foreignSection struct {
	name    string
	cidrs   []string
	pickers []*hostPicker
	pos     int
	dead    int
}

// loadForeignSections reads foreign-ranges.txt: provider sections start
// with "# --- Name (N CIDRs; source) ---".
func loadForeignSections(path string) ([]*foreignSection, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var sections []*foreignSection
	var cur *foreignSection
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "# --- ") {
			cur = &foreignSection{name: sectionName(strings.TrimPrefix(line, "# --- "))}
			sections = append(sections, cur)
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") || cur == nil {
			continue
		}
		_, ipnet, err := net.ParseCIDR(line)
		if err != nil {
			return nil, fmt.Errorf("bad CIDR %q in %s", line, path)
		}
		if ipnet.IP.To4() == nil {
			continue // IPv4-only scanner: an IPv6 line is skipped, not fatal
		}
		cur.cidrs = append(cur.cidrs, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	var nonEmpty []*foreignSection
	for _, s := range sections {
		if len(s.cidrs) > 0 {
			nonEmpty = append(nonEmpty, s)
		}
	}
	return nonEmpty, nil
}

var sectionCountRe = regexp.MustCompile(` \(\d+ CIDRs?;.*$`)

// sectionName cuts the "(N CIDRs; source) ---" tail off a section
// header, keeping any parentheses that belong to the name itself
// ("Akamai (origin ACL supernets, not edges)").
func sectionName(h string) string {
	return strings.TrimSpace(sectionCountRe.ReplaceAllString(h, ""))
}

// fileHasProviderSections is true when a ranges file is organised in
// "# --- Provider ..." sections (foreign-ranges.txt).
func fileHasProviderSections(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for i := 0; sc.Scan() && i < 200; i++ {
		if strings.HasPrefix(sc.Text(), "# --- ") {
			return true
		}
	}
	return false
}

func (s *foreignSection) pick(rng *mrand.Rand, skip []*net.IPNet, seen map[string]string) (string, bool) {
	for s.dead < len(s.cidrs) {
		i := s.pos % len(s.cidrs)
		s.pos++
		if s.pickers[i] == nil {
			p, err := newHostPicker(s.cidrs[i])
			if err != nil {
				p = &hostPicker{} // unusable entry: counts as exhausted
			}
			s.pickers[i] = p
		}
		p := s.pickers[i]
		if p.dead {
			continue
		}
		ip, ok := p.next(rng)
		if !ok {
			p.dead = true // this CIDR has no unused host left
			s.dead++
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		if inAnyNet(ip, skip) {
			continue
		}
		return ip, true
	}
	return "", false
}

func inAnyNet(ip string, nets []*net.IPNet) bool {
	parsed := net.ParseIP(ip)
	for _, n := range nets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// sampleForeignRanges samples foreign-ranges.txt fairly across its
// provider sections and returns the IPs plus each IP's provider, so an
// open result can say whose edge it is. Providers take turns (one IP
// each per round, random order); inside a provider the CIDRs also take
// turns in random order and the host is random — so AWS/GitHub with
// thousands of tiny CIDRs cannot drown a provider with six, and the
// first CIDRs in the file are not favoured.
func sampleForeignRanges(path string, maxIPs int) ([]string, map[string]string, error) {
	return sampleForeignRangesSeed(path, maxIPs, time.Now().UnixNano())
}

func sampleForeignRangesSeed(path string, maxIPs int, seed int64) ([]string, map[string]string, error) {
	secs, err := loadForeignSections(path)
	if err != nil {
		return nil, nil, err
	}
	if len(secs) == 0 || maxIPs <= 0 {
		return nil, nil, fmt.Errorf("no provider sections in %s", path)
	}
	rng := mrand.New(mrand.NewSource(seed))
	for _, s := range secs {
		rng.Shuffle(len(s.cidrs), func(i, j int) { s.cidrs[i], s.cidrs[j] = s.cidrs[j], s.cidrs[i] })
		s.pickers = make([]*hostPicker, len(s.cidrs))
	}
	rng.Shuffle(len(secs), func(i, j int) { secs[i], secs[j] = secs[j], secs[i] })

	skip := builtinSkipNets()
	providers := map[string]string{}
	var out []string
	live := secs
	for len(out) < maxIPs && len(live) > 0 {
		next := live[:0:0]
		for _, s := range live {
			if len(out) >= maxIPs {
				next = append(next, s)
				continue
			}
			ip, ok := s.pick(rng, skip, providers)
			if !ok {
				continue // provider exhausted
			}
			providers[ip] = s.name
			out = append(out, ip)
			next = append(next, s)
		}
		live = next
	}
	rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out, providers, nil
}

// foreignRangesDate reads the "# Generated: YYYY-MM-DD" line that
// tools/update-foreign-ranges.py writes into foreign-ranges.txt.
func foreignRangesDate(path string) (time.Time, bool) {
	f, err := os.Open(path)
	if err != nil {
		return time.Time{}, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for i := 0; sc.Scan() && i < 20; i++ {
		line := strings.TrimSpace(sc.Text())
		if rest, ok := strings.CutPrefix(line, "# Generated:"); ok {
			t, err := time.Parse("2006-01-02", strings.TrimSpace(rest))
			return t, err == nil
		}
	}
	return time.Time{}, false
}

// foreignRangesStaleDays: older than this, the menu warns.
const foreignRangesStaleDays = 60

// foreignRangesAgeNote returns a short Persian note when the foreign
// ranges are old or have no date ("" when fresh). Provider ranges move,
// so a stale file silently scans dead addresses.
func foreignRangesAgeNote(path string, now time.Time) string {
	t, ok := foreignRangesDate(path)
	if !ok {
		return "توجه: تاریخ ساخت فایل رنج‌های خارج معلوم نیست؛ اگر قدیمی است tools/update-foreign-ranges.py را اجرا کن."
	}
	days := int(now.Sub(t).Hours() / 24)
	if days > foreignRangesStaleDays {
		return fmt.Sprintf("هشدار: فایل رنج‌های خارج %d روز پیش ساخته شده و احتمالاً کهنه است؛ tools/update-foreign-ranges.py را اجرا کن.", days)
	}
	return ""
}
