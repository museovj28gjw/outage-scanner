package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeTempRanges(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "ranges.txt")
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGeneratorYieldsEachIPExactlyOnce(t *testing.T) {
	// 1.2.3.0/30 -> usable .1, .2 (network/broadcast skipped)
	// 1.2.4.0/30 -> usable .1, .2 ; 1.2.5.5/32 -> single IP
	p := writeTempRanges(t, "# comment\n1.2.3.0/30\n1.2.4.0/30\n1.2.5.5/32\n")
	gen, err := newFullScanGenerator(p, "", t.TempDir(), 42)
	if err != nil {
		t.Fatal(err)
	}
	if gen.Total() != 5 {
		t.Fatalf("Total() = %d, want 5", gen.Total())
	}
	seen := map[string]int{}
	for {
		ip, ok := gen.Next()
		if !ok {
			break
		}
		seen[ip]++
	}
	if len(seen) != 5 {
		t.Fatalf("yielded %d distinct IPs, want 5: %v", len(seen), seen)
	}
	for ip, n := range seen {
		if n != 1 {
			t.Fatalf("IP %s yielded %d times", ip, n)
		}
	}
	for _, want := range []string{"1.2.3.1", "1.2.3.2", "1.2.4.1", "1.2.4.2", "1.2.5.5"} {
		if seen[want] != 1 {
			t.Fatalf("missing IP %s in %v", want, seen)
		}
	}
	if gen.Index() != 5 {
		t.Fatalf("Index() = %d, want 5", gen.Index())
	}
	if _, ok := gen.Next(); ok {
		t.Fatal("Next() after exhaustion must return ok=false")
	}
}

func TestGeneratorOverlappingCIDRsDeduped(t *testing.T) {
	p := writeTempRanges(t, "1.2.3.0/30\n1.2.3.0/29\n")
	gen, err := newFullScanGenerator(p, "", t.TempDir(), 7)
	if err != nil {
		t.Fatal(err)
	}
	// /29 usable: .1-.6 (6 IPs); the /30 is inside it.
	if gen.Total() != 6 {
		t.Fatalf("Total() = %d, want 6 (overlaps merged)", gen.Total())
	}
	seen := map[string]bool{}
	for {
		ip, ok := gen.Next()
		if !ok {
			break
		}
		if seen[ip] {
			t.Fatalf("duplicate IP %s", ip)
		}
		seen[ip] = true
	}
}

func TestGeneratorSkipsPrivateAndBroadcast(t *testing.T) {
	// Private ranges must never be yielded even if listed.
	p := writeTempRanges(t, "10.0.0.0/30\n192.168.1.0/30\n1.2.3.0/30\n")
	gen, err := newFullScanGenerator(p, "", t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if gen.Total() != 2 {
		t.Fatalf("Total() = %d, want 2 (only 1.2.3.1/.2)", gen.Total())
	}
	for {
		ip, ok := gen.Next()
		if !ok {
			break
		}
		if strings.HasPrefix(ip, "10.") || strings.HasPrefix(ip, "192.168.") {
			t.Fatalf("private IP yielded: %s", ip)
		}
	}
}

func TestGeneratorExcludeFileRespected(t *testing.T) {
	dir := t.TempDir()
	ranges := filepath.Join(dir, "ranges.txt")
	exclude := filepath.Join(dir, "exclude.txt")
	if err := os.WriteFile(ranges, []byte("5.6.7.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Exclude the first half of the /24.
	if err := os.WriteFile(exclude, []byte("# mine\n5.6.7.0/25\n"), 0644); err != nil {
		t.Fatal(err)
	}
	gen, err := newFullScanGenerator(ranges, exclude, dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	// /24 usable = 254 (.1-.254); minus /25's usable .1-.127 (127) = 127 left (.128-.254).
	if gen.Total() != 127 {
		t.Fatalf("Total() = %d, want 127", gen.Total())
	}
	for {
		ip, ok := gen.Next()
		if !ok {
			break
		}
		parsed := net.ParseIP(ip).To4()
		if parsed[3] < 128 {
			t.Fatalf("excluded IP yielded: %s", ip)
		}
	}

	// Missing exclude file = just the built-in skip list, no error.
	gen2, err := newFullScanGenerator(ranges, filepath.Join(dir, "no-such-file.txt"), dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	if gen2.Total() != 254 {
		t.Fatalf("Total() with missing exclude = %d, want 254", gen2.Total())
	}
	if _, err := loadExcludeCIDRs(filepath.Join(dir, "no-such-file.txt")); err != nil {
		t.Fatalf("loadExcludeCIDRs(missing) must not error: %v", err)
	}
}

func TestPermuteIndexIsTruePermutation(t *testing.T) {
	for _, n := range []int{2, 3, 5, 17, 100, 1000, 10007} {
		for _, seed := range []int64{0, 1, 42, -7, 123456789} {
			seen := make([]bool, n)
			for i := 0; i < n; i++ {
				j := permuteIndex(i, n, seed)
				if j < 0 || j >= n {
					t.Fatalf("permuteIndex(%d, %d, %d) = %d out of range", i, n, seed, j)
				}
				if seen[j] {
					t.Fatalf("permuteIndex not a permutation: n=%d seed=%d duplicate %d", n, seed, j)
				}
				seen[j] = true
			}
		}
	}
}

func TestPermuteIndexSeedChangesOrder(t *testing.T) {
	n := 1000
	same := 0
	for i := 0; i < n; i++ {
		if permuteIndex(i, n, 42) == permuteIndex(i, n, 43) {
			same++
		}
	}
	// Two different seeds must not give (nearly) the same order.
	if same > n/10 {
		t.Fatalf("seeds 42 and 43 agree on %d/%d positions", same, n)
	}
	// Same seed is deterministic.
	for i := 0; i < n; i++ {
		if permuteIndex(i, n, 42) != permuteIndex(i, n, 42) {
			t.Fatal("same seed must give same order")
		}
	}
	// Different seeds give different generator order too.
	p := writeTempRanges(t, "1.2.3.0/24\n")
	g1, _ := newFullScanGenerator(p, "", t.TempDir(), 42)
	g2, _ := newFullScanGenerator(p, "", t.TempDir(), 43)
	var o1, o2 []string
	for {
		ip, ok := g1.Next()
		if !ok {
			break
		}
		o1 = append(o1, ip)
	}
	for {
		ip, ok := g2.Next()
		if !ok {
			break
		}
		o2 = append(o2, ip)
	}
	if len(o1) != len(o2) || len(o1) == 0 {
		t.Fatalf("generator totals differ: %d vs %d", len(o1), len(o2))
	}
	diff := 0
	for i := range o1 {
		if o1[i] != o2[i] {
			diff++
		}
	}
	if diff == 0 {
		t.Fatal("different seeds gave identical generator order")
	}
}

func TestCheckpointSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.state.json")
	want := fullScanCheckpoint{
		Seed: 99, Index: 12345, Checked: 12345, Open: 12, Refused: 34,
		Timeout: 100, Unreachable: 5, Started: "2026-12-04T00:00:00Z",
	}
	if err := saveFullScanCheckpoint(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := loadFullScanCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", got, want)
	}
	// The JSON must carry exactly the spec'd field names.
	raw, _ := os.ReadFile(path)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"seed", "index", "checked", "open", "refused", "timeout", "unreachable", "started"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("checkpoint JSON missing field %q: %s", k, raw)
		}
	}
	if _, err := loadFullScanCheckpoint(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("loading a missing checkpoint must error")
	}
}

func TestCheckpointResumeContinuesFromIndex(t *testing.T) {
	p := writeTempRanges(t, "1.2.3.0/24\n1.2.4.0/24\n")
	gen, err := newFullScanGenerator(p, "", t.TempDir(), 42)
	if err != nil {
		t.Fatal(err)
	}
	// Advance 10, save a checkpoint at that index.
	var first []string
	for i := 0; i < 10; i++ {
		ip, ok := gen.Next()
		if !ok {
			t.Fatal("generator exhausted early")
		}
		first = append(first, ip)
	}
	cp := fullScanCheckpoint{Seed: 42, Index: gen.Index(), Checked: 10, Open: 1, Started: time.Now().UTC().Format(time.RFC3339)}
	dir := t.TempDir()
	statePath := filepath.Join(dir, "out.state.json")
	if err := saveFullScanCheckpoint(statePath, cp); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadFullScanCheckpoint(statePath)
	if err != nil {
		t.Fatal(err)
	}
	// A fresh generator seeking to the saved index must continue with
	// exactly the IPs the first generator would have yielded next —
	// no repeats, no gaps.
	gen2, err := newFullScanGenerator(p, "", t.TempDir(), loaded.Seed)
	if err != nil {
		t.Fatal(err)
	}
	gen2.Seek(loaded.Index)
	rest := []string{}
	for {
		ip, ok := gen2.Next()
		if !ok {
			break
		}
		rest = append(rest, ip)
	}
	// Continue the first generator to the end for comparison.
	tail := []string{}
	for {
		ip, ok := gen.Next()
		if !ok {
			break
		}
		tail = append(tail, ip)
	}
	if len(rest) != len(tail) {
		t.Fatalf("resumed tail len %d, want %d", len(rest), len(tail))
	}
	for i := range rest {
		if rest[i] != tail[i] {
			t.Fatalf("resumed IP %d = %s, want %s", i, rest[i], tail[i])
		}
	}
	for _, ip := range rest {
		for _, f := range first {
			if ip == f {
				t.Fatalf("resumed scan repeated an already-scanned IP %s", ip)
			}
		}
	}
}

func TestPrefixSummarySorted(t *testing.T) {
	counts := map[string]*prefixCounts{
		"5.6.7.0/24": {Open: 2, Refused: 1, Sampled: 10},
		"1.2.3.0/24": {Open: 1, Refused: 0, Sampled: 5},
		"1.2.4.0/24": {Open: 0, Refused: 3, Sampled: 7},
	}
	path := filepath.Join(t.TempDir(), "out-prefixes.json")
	if err := writePrefixSummary(path, counts); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var entries []prefixSummaryEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(entries))
	}
	if entries[0].Prefix != "1.2.3.0/24" || entries[1].Prefix != "1.2.4.0/24" || entries[2].Prefix != "5.6.7.0/24" {
		t.Fatalf("prefixes not sorted numerically: %v", entries)
	}
	if entries[0].Open != 1 || entries[2].Refused != 1 {
		t.Fatalf("counts wrong: %+v", entries)
	}
}

func TestDialTCPPreciseLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	verdict, lat := dialTCPPrecise("127.0.0.1", addr.Port, 2*time.Second)
	if verdict != "open" {
		t.Fatalf("open port verdict = %q, want open", verdict)
	}
	if lat < 0 {
		t.Fatalf("latency %d < 0", lat)
	}

	// A closed port on loopback must be "refused" (ECONNREFUSED).
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln2.Addr().(*net.TCPAddr).Port
	ln2.Close()
	verdict, _ = dialTCPPrecise("127.0.0.1", closedPort, 2*time.Second)
	if verdict != "refused" {
		t.Fatalf("closed port verdict = %q, want refused", verdict)
	}
}

func TestFullScanRequiresConfirmation(t *testing.T) {
	cfg := scanConfig{workers: 10, timeout: time.Second, out: "x", dataDir: t.TempDir()}
	_, err := runFullScan(cfg, fullScanOptions{RangesFile: "nope.txt", Confirmed: false})
	if err == nil {
		t.Fatal("runFullScan without Confirmed must return an error and not scan")
	}
	if !strings.Contains(err.Error(), "تأیید") {
		t.Fatalf("error should explain confirmation in Persian, got: %v", err)
	}
}

func TestFullScanSmallEndToEnd(t *testing.T) {
	// A tiny real run: 2 usable IPs on loopback-adjacent TEST range?
	// Use 127.0.0.1/32-style targets via a ranges file of public IPs
	// that refuse fast is network-dependent, so instead run the scan
	// over a small file and only assert bookkeeping: it finishes,
	// writes a JSONL + prefix + state file, and counts add up.
	// 192.0.2.0/24 is documentation space (excluded) — use 8.8.8.8/32
	// and 1.1.1.1/32, single port 443, short timeout; verdicts may be
	// open/refused/timeout/unreachable depending on the sandbox, but
	// checked must equal total checks and files must exist.
	dir := t.TempDir()
	ranges := filepath.Join(dir, "ranges.txt")
	if err := os.WriteFile(ranges, []byte("8.8.8.8/32\n1.1.1.1/32\n"), 0644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "full")
	cfg := scanConfig{workers: 5, timeout: 2 * time.Second, out: out, dataDir: dir, tag: "test-tag"}
	stats, err := runFullScan(cfg, fullScanOptions{
		RangesFile: ranges, Seed: 5, Ports: []int{443},
		Confirmed: true, Rate: 100, Workers: 5, OutPrefix: out,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Total != 2 {
		t.Fatalf("Total = %d, want 2", stats.Total)
	}
	if stats.Checked != 2 {
		t.Fatalf("Checked = %d, want 2", stats.Checked)
	}
	if stats.Open+stats.Refused+stats.Timeout+stats.Unreachable+stats.Closed != stats.Checked {
		t.Fatalf("counters do not add up: %+v", stats)
	}
	for _, p := range []string{out + ".jsonl", out + ".state.json", out + "-prefixes.json"} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected output file %s: %v", p, err)
		}
	}
	// Every JSONL record (if any) must be Mode tcp with the tag.
	raw, _ := os.ReadFile(out + ".jsonl")
	if len(raw) > 0 {
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			var r Result
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatalf("bad JSONL line %q: %v", line, err)
			}
			if r.Mode != "tcp" {
				t.Fatalf("JSONL Mode = %q, want tcp", r.Mode)
			}
			if r.Tag != "test-tag" {
				t.Fatalf("JSONL Tag = %q, want test-tag", r.Tag)
			}
		}
	}
	// Resume from the finished state: a second run must check 0 new
	// IPs (index already at Total) and keep the counters.
	stats2, err := runFullScan(cfg, fullScanOptions{
		RangesFile: ranges, Ports: []int{443},
		Confirmed: true, Resume: true, Rate: 100, Workers: 5, OutPrefix: out,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats2.Checked != stats.Checked {
		t.Fatalf("resumed Checked = %d, want %d (already finished)", stats2.Checked, stats.Checked)
	}
}

func TestGeneratorConstantMemoryLarge(t *testing.T) {
	// ~1M usable IPs from a /12-ish set of CIDRs (16 x /16 = 1,048,576
	// minus network/broadcast per /16). Generating all of them must
	// stay bounded: the generator holds only intervals, never a list.
	var sb strings.Builder
	for i := 0; i < 16; i++ {
		fmt.Fprintf(&sb, "11.%d.0.0/16\n", i)
	}
	p := writeTempRanges(t, sb.String())
	gen, err := newFullScanGenerator(p, "", t.TempDir(), 11)
	if err != nil {
		t.Fatal(err)
	}
	if gen.Total() < 1000000 {
		t.Fatalf("Total() = %d, want >= 1M", gen.Total())
	}
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	n := 0
	for {
		if _, ok := gen.Next(); !ok {
			break
		}
		n++
	}
	if n != gen.Total() {
		t.Fatalf("generated %d IPs, want %d", n, gen.Total())
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	// Generous bound: HeapAlloc growth must stay well under 200MB.
	// (In practice it is a few MB: only interval tables are retained.)
	growth := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if growth > 50*1024*1024 {
		t.Fatalf("memory grew by %d bytes over 1M generated IPs (bound 50MB)", growth)
	}
	t.Logf("generated %d IPs, HeapAlloc delta %d bytes", n, growth)
}
