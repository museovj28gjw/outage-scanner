package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Regression tests for the v7 bug list. Each one failed on the v6 code.

// A (B1): an existing results.json must survive the writability check.
func TestRegressOutputCheckKeepsExistingFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "results")
	if err := os.WriteFile(out+".json", []byte("[1]"), 0o644); err != nil {
		t.Fatal(err)
	}
	checkOutWritable(scanConfig{out: out, yes: true})
	b, err := os.ReadFile(out + ".json")
	if err != nil || string(b) != "[1]" {
		t.Fatalf("results.json was lost or changed: %v %q", err, b)
	}
}

// B (B2): lowercase content-length must not stall readHTTPBody.
func TestRegressLowercaseContentLength(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		c2.Write([]byte("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello"))
	}()
	c1.SetDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	body, _, err := readHTTPBody(c1)
	if err != nil || string(body) != "hello" {
		t.Fatalf("body=%q err=%v", body, err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("readHTTPBody waited %v for a body it already had", time.Since(start))
	}
}

// C (B3): running out of sockets is a local error, never "closed".
func TestRegressLocalErrorIsNotClosed(t *testing.T) {
	err := &net.OpError{Op: "dial", Err: os.NewSyscallError("socket", syscall.EMFILE)}
	if v := dialVerdict(err); v != "local-error" {
		t.Fatalf("dialVerdict(EMFILE) = %q, want local-error", v)
	}
	if v, _ := func() (string, int64) { return "", 0 }(); v != "" {
		t.Fatal("unreachable")
	}
}

// F (B14): the permutation must not have a constant stride.
func TestRegressPermutationNoConstantStride(t *testing.T) {
	n := 10841088
	seen := map[int]bool{}
	for i := 0; i < 64; i++ {
		d := permuteIndex(i+1, n, 7) - permuteIndex(i, n, 7)
		seen[((d%n)+n)%n] = true
	}
	if len(seen) < 32 {
		t.Fatalf("only %d distinct strides in 64 steps: affine permutation", len(seen))
	}
}

func TestRegressPermutationBijectionSmall(t *testing.T) {
	for _, n := range []int{1, 2, 3, 7, 100, 1000, 4097} {
		seen := make([]bool, n)
		for i := 0; i < n; i++ {
			p := permuteIndex(i, n, 12345)
			if p < 0 || p >= n || seen[p] {
				t.Fatalf("n=%d: not a bijection at i=%d (p=%d)", n, i, p)
			}
			seen[p] = true
		}
	}
	if permuteIndex(5, 1000, 1) == permuteIndex(5, 1000, 2) && permuteIndex(6, 1000, 1) == permuteIndex(6, 1000, 2) {
		t.Fatal("seed does not change the order")
	}
}

// B9: SERVFAIL is a resolver failure, not proof of filtering.
func TestRegressServfailIsNotFiltered(t *testing.T) {
	control := controlSet{ok: true, a: []string{"93.184.216.34"}}
	if v, open := dnsVerdict(dnsReply{rcode: 2}, true, control, false); v != "servfail" || open {
		t.Fatalf("got %q open=%v, want servfail", v, open)
	}
}

// B9: a private control answer can never be a valid control.
func TestRegressControlMustBePublic(t *testing.T) {
	for _, bad := range [][]string{{"10.10.34.5"}, {"127.0.0.1"}, {"100.64.1.1"}, {"0.0.0.0"}, {"8.8.8.8", "192.168.1.1"}} {
		if allPublic(bad) {
			t.Fatalf("allPublic(%v) = true", bad)
		}
	}
	if !allPublic([]string{"93.184.216.34", "2606:4700::1111"}) {
		t.Fatal("public addresses refused")
	}
}

// B9: lenient mode (2nd domain) calls a different public answer "answered".
func TestRegressLenientSecondDomain(t *testing.T) {
	rep := dnsReply{rcode: 0, answers: 1, a: []string{"151.101.1.1"}}
	strict := controlSet{ok: true, a: []string{"104.16.0.1"}}
	if v, _ := dnsVerdict(rep, true, strict, false); v != "hijacked" {
		t.Fatalf("strict = %q", v)
	}
	len2 := strict
	len2.lenient = true
	if v, open := dnsVerdict(rep, true, len2, false); v != "answered" || !open {
		t.Fatalf("lenient = %q open=%v", v, open)
	}
	priv := dnsReply{rcode: 0, answers: 1, a: []string{"10.0.0.1"}}
	if v, _ := dnsVerdict(priv, true, len2, false); v != "hijacked" {
		t.Fatalf("private answer in lenient mode = %q, must stay hijacked", v)
	}
}

func TestRegressParseControls(t *testing.T) {
	if _, err := parseControls("8.8.8.8,,1.1.1.1"); err == nil {
		t.Fatal("empty item accepted")
	}
	if _, err := parseControls("dns.google"); err == nil {
		t.Fatal("hostname accepted")
	}
	got, err := parseControls("۸.۸.۸.۸،1.1.1.1")
	if err != nil || len(got) != 2 || got[0] != "8.8.8.8" {
		t.Fatalf("got %v %v", got, err)
	}
}

// B3: the soft limit never goes above the hard limit.
func TestRegressNofileTarget(t *testing.T) {
	s, h := nofileTarget(1024, 4096, 500, false)
	if s != 4096 || h != 4096 {
		t.Fatalf("soft=%d hard=%d, want 4096/4096", s, h)
	}
	s, h = nofileTarget(1024, 4096, 500, true)
	if s < 16384 || h < s {
		t.Fatalf("root: soft=%d hard=%d", s, h)
	}
	s, h = nofileTarget(1<<20, 1<<20, 500, false)
	if s != 1<<20 {
		t.Fatalf("lowered an already high limit: %d", s)
	}
}

// B4/B10 helpers
func TestRegressParseContentLength(t *testing.T) {
	for _, c := range []struct {
		in string
		n  int
		ok bool
	}{{"Content-Length: 12", 12, true}, {"content-length: 7", 7, true}, {"CONTENT-LENGTH:3", 3, true}, {"Content-Length: -4", 0, false}, {"X-Content-Length: 5", 0, false}} {
		n, ok := parseContentLength(c.in)
		if ok != c.ok || (ok && n != c.n) {
			t.Fatalf("%q → %d,%v", c.in, n, ok)
		}
	}
}

func TestRegressNormalizeInput(t *testing.T) {
	if got := normalizeInput(" ۴۴۳،۸۰ "); got != "443,80" {
		t.Fatalf("got %q", got)
	}
	if got := normalizeInput("\"1.2.3.0/24\""); got != "1.2.3.0/24" {
		t.Fatalf("got %q", got)
	}
}

// Stability ranking: fast-but-flaky must rank below slower-but-stable.
func TestStabilityRanking(t *testing.T) {
	flaky := computeStability([]int64{20, 25, 22}, 2) // 40% loss, fast
	stable := computeStability([]int64{90, 92, 91, 90, 93}, 0)
	if !stabilityLess(&stable, &flaky) {
		t.Fatalf("stable %+v should beat flaky %+v", stable, flaky)
	}
	if flaky.LossPct != 40 {
		t.Fatalf("loss = %v", flaky.LossPct)
	}
	if stable.Score <= flaky.Score {
		t.Fatalf("score order wrong: %v vs %v", stable.Score, flaky.Score)
	}
}

func TestBestLineFormats(t *testing.T) {
	cases := map[string]Result{
		"1.2.3.4":            {IP: "1.2.3.4", Port: 443, Mode: "tcp"},
		"1.2.3.4:8443":       {IP: "1.2.3.4", Port: 8443, Mode: "tcp"},
		"1.2.3.4 example.ir": {IP: "1.2.3.4", Port: 443, Mode: "sni", Detail: "tls-ok sni=example.ir"},
		"9.9.9.9":            {IP: "9.9.9.9", Port: 53, Mode: "dns"},
	}
	for want, r := range cases {
		if got := bestLine(r); got != want {
			t.Fatalf("bestLine = %q, want %q", got, want)
		}
	}
}

// B10: the verdict spool keeps memory bounded but loses nothing.
func TestSpoolKeepsEveryVerdict(t *testing.T) {
	old := maxMemVerdicts
	maxMemVerdicts = 10
	defer func() { maxMemVerdicts = old }()
	jobs := make([]job, 0, 100)
	for i := 0; i < 100; i++ {
		jobs = append(jobs, job{ip: fmt.Sprintf("10.0.0.%d", i), port: 1})
	}
	open, all := runJobsCollect(jobs, scanConfig{workers: 8}, func(j job) Result {
		return Result{IP: j.ip, Port: j.port, Mode: "tcp", Verdict: "timeout"}
	})
	if len(open) != 0 || len(all) > 10 {
		t.Fatalf("open=%d all=%d: memory not bounded", len(open), len(all))
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "r")
	finish(open, all, 100, scanConfig{out: out})
	b, err := os.ReadFile(out + "-verdicts.json")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), `"verdict": "timeout"`); n != 100 {
		t.Fatalf("verdicts file has %d entries, want 100", n)
	}
}

// B4: after an interrupt no new pass starts.
func TestInterruptStopsNextPass(t *testing.T) {
	markInterrupted()
	defer resetInterrupted()
	called := false
	open, all := runJobsCollect([]job{{ip: "1.1.1.1", port: 1}}, scanConfig{workers: 1}, func(j job) Result { called = true; return Result{} })
	if called || open != nil || all != nil {
		t.Fatal("a pass ran after the interrupt flag was set")
	}
}

var _ = errors.New

// E (B7): only a real TLS alert (or reset) is a tls-alert; random error
// text that merely contains "alert" must not be.
func TestRegressTLSVerdictNoTextGuessing(t *testing.T) {
	v, _ := tlsHandshakeVerdict(errors.New("something alert something"))
	if v == "tls-alert" {
		t.Fatalf("plain text containing 'alert' classified as tls-alert")
	}
}

// B5: kill in the middle + resume = every IP exactly once, no gaps.
func TestFullScanKillAndResumeExact(t *testing.T) {
	dir := t.TempDir()
	ranges := filepath.Join(dir, "r.txt")
	os.WriteFile(ranges, []byte("203.0.113.0/24\n"), 0o644)
	// 203.0.113.0/24 is a documentation range: builtin skip would drop it,
	// so use a range outside the skip list.
	os.WriteFile(ranges, []byte("5.200.0.0/24\n"), 0o644)
	var mu sync.Mutex
	dialed := map[string]int{}
	oldDial := dialTCPFn
	defer func() { dialTCPFn = oldDial }()
	cut := atomic.Bool{}
	dialTCPFn = func(ip string, port int, to time.Duration) (string, int64) {
		mu.Lock()
		dialed[ip]++
		n := len(dialed)
		mu.Unlock()
		if n == 90 && !cut.Load() {
			cut.Store(true)
			markInterrupted()
			syscall.Kill(syscall.Getpid(), syscall.SIGINT)
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(time.Millisecond)
		return "open", 1
	}
	cfg := scanConfig{timeout: time.Second, dataDir: dir, out: filepath.Join(dir, "fs")}
	opts := fullScanOptions{RangesFile: ranges, Seed: 3, Confirmed: true, Rate: 100000, Workers: 16, OutPrefix: cfg.out}
	st1, err := runFullScan(cfg, opts)
	resetInterrupted()
	if err != nil || !st1.Interrupted {
		t.Fatalf("first run: err=%v interrupted=%v", err, st1.Interrupted)
	}
	if st1.Checked <= 0 || st1.Checked >= 254 {
		t.Fatalf("first run checked %d", st1.Checked)
	}
	opts.Resume = true
	st2, err := runFullScan(cfg, opts)
	if err != nil || st2.Interrupted {
		t.Fatalf("resume: err=%v interrupted=%v", err, st2.Interrupted)
	}
	if st2.Checked != 254 || st2.Open != 254 {
		t.Fatalf("after resume checked=%d open=%d, want 254/254", st2.Checked, st2.Open)
	}
	data, _ := os.ReadFile(cfg.out + ".jsonl")
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	seen := map[string]bool{}
	for _, l := range lines {
		var r Result
		if json.Unmarshal([]byte(l), &r) != nil {
			t.Fatalf("bad jsonl line %q", l)
		}
		if seen[r.IP] {
			t.Fatalf("duplicate %s in jsonl", r.IP)
		}
		seen[r.IP] = true
	}
	if len(seen) != 254 {
		t.Fatalf("jsonl has %d unique IPs, want 254 (gap)", len(seen))
	}
}

// B5: resume refuses a changed ranges file / ports.
func TestFullScanResumeFingerprint(t *testing.T) {
	dir := t.TempDir()
	ranges := filepath.Join(dir, "r.txt")
	os.WriteFile(ranges, []byte("5.200.0.0/28\n"), 0o644)
	oldDial := dialTCPFn
	defer func() { dialTCPFn = oldDial }()
	dialTCPFn = func(ip string, port int, to time.Duration) (string, int64) { return "refused", 1 }
	cfg := scanConfig{timeout: time.Second, dataDir: dir, out: filepath.Join(dir, "fp")}
	opts := fullScanOptions{RangesFile: ranges, Seed: 1, Confirmed: true, Rate: 100000, Workers: 4, OutPrefix: cfg.out}
	if _, err := runFullScan(cfg, opts); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(ranges, []byte("5.200.0.0/27\n"), 0o644)
	opts.Resume = true
	if _, err := runFullScan(cfg, opts); err == nil {
		t.Fatal("resume with a changed ranges file was accepted")
	}
	os.WriteFile(ranges, []byte("5.200.0.0/28\n"), 0o644)
	opts.Ports = []int{443, 80}
	if _, err := runFullScan(cfg, opts); err == nil {
		t.Fatal("resume with changed ports was accepted")
	}
}

// B3/B5: local errors are counted on their own, never as closed.
func TestFullScanLocalErrorCounted(t *testing.T) {
	dir := t.TempDir()
	ranges := filepath.Join(dir, "r.txt")
	os.WriteFile(ranges, []byte("5.200.0.0/28\n"), 0o644)
	oldDial := dialTCPFn
	defer func() { dialTCPFn = oldDial }()
	dialTCPFn = func(ip string, port int, to time.Duration) (string, int64) { return "local-error", 1 }
	cfg := scanConfig{timeout: time.Second, dataDir: dir, out: filepath.Join(dir, "le")}
	st, err := runFullScan(cfg, fullScanOptions{RangesFile: ranges, Confirmed: true, Rate: 100000, Workers: 4, OutPrefix: cfg.out})
	if err != nil || st.LocalError != 14 || st.Closed != 0 {
		t.Fatalf("err=%v localError=%d closed=%d", err, st.LocalError, st.Closed)
	}
}

func TestValidateCLI(t *testing.T) {
	ok := cliValues{repeat: 5, out: "results"}
	if err := validateCLI(map[string]bool{}, 0, nil, ok); err != nil {
		t.Fatal(err)
	}
	bad := []struct {
		name string
		set  map[string]bool
		n    int
		v    cliValues
	}{
		{"positional", map[string]bool{}, 1, ok},
		{"host without sni", map[string]bool{"host": true}, 0, cliValues{repeat: 5, host: "a.com"}},
		{"dot without resolvers", map[string]bool{"dot": true}, 0, ok},
		{"resume without all-ranges", map[string]bool{"resume": true}, 0, ok},
		{"sni + sni-list", map[string]bool{}, 0, cliValues{repeat: 5, sni: "a.com", sniList: "x"}},
		{"bad host", map[string]bool{"host": true}, 0, cliValues{repeat: 5, sni: "a.com", host: "a b"}},
		{"newline tag", map[string]bool{}, 0, cliValues{repeat: 5, tag: "a\nb"}},
	}
	for _, c := range bad {
		args := []string{"x"}
		if err := validateCLI(c.set, c.n, args, c.v); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

// Android/Termux argv bug: executable path leaked into argv[1] must be
// dropped, real stray positional args must survive for validateCLI.
func TestDropSelfArg(t *testing.T) {
	const exe = "/data/data/com.termux/files/home/shahrah2/shahrah-azad-scanner-arm64"
	const argv0 = "./shahrah-azad-scanner-arm64"
	cases := []struct {
		name string
		argv []string
		a0   string
		exe  string
		want []string
	}{
		{"no args", []string{argv0}, argv0, exe, []string{argv0}},
		{"termux duplicate abs path", []string{argv0, exe}, argv0, exe, []string{argv0}},
		{"exact argv0", []string{argv0, argv0}, argv0, exe, []string{argv0}},
		{"loader argv0", []string{"/system/bin/linker64", exe}, "/system/bin/linker64", exe, []string{"/system/bin/linker64"}},
		{"same basename other dir", []string{argv0, "/tmp/other/shahrah-azad-scanner-arm64"}, argv0, exe, []string{argv0}},
		{"bare basename kept", []string{argv0, "shahrah-azad-scanner-arm64"}, argv0, exe, []string{argv0, "shahrah-azad-scanner-arm64"}},
		{"real positional kept", []string{argv0, "1.2.3.0/24"}, argv0, exe, []string{argv0, "1.2.3.0/24"}},
		{"second positional untouched", []string{argv0, "1.2.3.0/24", exe}, argv0, exe, []string{argv0, "1.2.3.0/24", exe}},
		{"exePath empty argv0 match", []string{argv0, argv0}, argv0, "", []string{argv0}},
		{"directory arg kept", []string{argv0, "/data/data/com.termux/files/home/shahrah2/"}, argv0, exe, []string{argv0, "/data/data/com.termux/files/home/shahrah2/"}},
		{"empty arg kept", []string{argv0, ""}, argv0, exe, []string{argv0, ""}},
		{"duplicate then flag kept", []string{argv0, exe, "-menu"}, argv0, exe, []string{argv0, "-menu"}},
	}
	for _, c := range cases {
		orig := append([]string(nil), c.argv...)
		got := dropSelfArg(c.argv, c.a0, c.exe)
		if strings.Join(got, "\x00") != strings.Join(c.want, "\x00") {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
		if strings.Join(c.argv, "\x00") != strings.Join(orig, "\x00") {
			t.Errorf("%s: input mutated %q", c.name, c.argv)
		}
	}
}

func TestFaWrapKeepsWordsWhole(t *testing.T) {
	out := faWrap("این یک جمله‌ی نسبتاً طولانی است که باید شکسته شود", 20)
	for _, l := range strings.Split(out, "\n") {
		if len([]rune(l)) > 20 {
			t.Fatalf("line too long: %q", l)
		}
	}
	if strings.Replace(out, "\n", " ", -1) != "این یک جمله‌ی نسبتاً طولانی است که باید شکسته شود" {
		t.Fatalf("words changed: %q", out)
	}
}
