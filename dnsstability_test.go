package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// dnsAnswerFor builds a valid A reply to req with the given IPv4.
func dnsAnswerFor(req []byte, ip string) []byte {
	r := append([]byte(nil), req...)
	r[2], r[3] = 0x81, 0x80 // QR, RD, RA, rcode 0
	binary.BigEndian.PutUint16(r[6:8], 1)
	r = append(r, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
	return append(r, net.ParseIP(ip).To4()...)
}

func fakeDNS(t *testing.T, h func(pc net.PacketConn, a net.Addr, req []byte)) {
	t.Helper()
	port := udpServer(t, h)
	old := dnsPort
	dnsPort = fmt.Sprint(port)
	t.Cleanup(func() { dnsPort = old })
}

var testControl = controlSet{ok: true, a: []string{"93.184.216.34"}}

func TestDNSProbeTryOutcomes(t *testing.T) {
	cases := []struct {
		name string
		h    func(pc net.PacketConn, a net.Addr, req []byte)
		want string
	}{
		{"ok", func(pc net.PacketConn, a net.Addr, q []byte) { pc.WriteTo(dnsAnswerFor(q, "93.184.216.34"), a) }, "ok"},
		{"mismatch", func(pc net.PacketConn, a net.Addr, q []byte) { pc.WriteTo(dnsAnswerFor(q, "151.101.1.1"), a) }, "mismatch"},
		{"blockpage", func(pc net.PacketConn, a net.Addr, q []byte) { pc.WriteTo(dnsAnswerFor(q, "10.10.34.5"), a) }, "blockpage"},
		{"timeout", func(pc net.PacketConn, a net.Addr, q []byte) {}, "timeout"},
		{"wrong-id-is-ignored", func(pc net.PacketConn, a net.Addr, q []byte) {
			r := dnsAnswerFor(q, "93.184.216.34")
			r[0] ^= 0xff
			pc.WriteTo(r, a)
		}, "timeout"},
		{"malformed", func(pc net.PacketConn, a net.Addr, q []byte) {
			r := append([]byte(nil), q[:12]...)
			r[2] = 0x81
			binary.BigEndian.PutUint16(r[6:8], 5) // claims 5 answers, has none
			pc.WriteTo(r, a)
		}, "malformed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fakeDNS(t, c.h)
			got := dnsProbeTry("127.0.0.1", "example.com", testControl, 400*time.Millisecond)
			if got.outcome != c.want {
				t.Fatalf("outcome = %q, want %q", got.outcome, c.want)
			}
		})
	}
}

// Every try uses a fresh transaction ID.
func TestDNSProbeFreshIDEachTry(t *testing.T) {
	var mu sync.Mutex
	ids := map[uint16]bool{}
	fakeDNS(t, func(pc net.PacketConn, a net.Addr, q []byte) {
		mu.Lock()
		ids[binary.BigEndian.Uint16(q[:2])] = true
		mu.Unlock()
		pc.WriteTo(dnsAnswerFor(q, "93.184.216.34"), a)
	})
	for i := 0; i < 3; i++ {
		dnsProbeTry("127.0.0.1", "example.com", testControl, time.Second)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ids) != 3 {
		t.Fatalf("saw %d distinct IDs in 3 tries, want 3", len(ids))
	}
}

func TestDNSStabilityClasses(t *testing.T) {
	ok := dnsTry{"ok", 20}
	st := dnsStabilityFrom([]dnsTry{ok, ok, ok})
	if st.Class != "stable" || st.Ok != 3 || st.Samples != 3 {
		t.Fatalf("%+v", st)
	}
	st = dnsStabilityFrom([]dnsTry{ok, {"timeout", 400}, {"mismatch", 30}})
	if st.Class != "unstable" || st.Ok != 1 || st.Outcomes["timeout"] != 1 || st.Outcomes["mismatch"] != 1 {
		t.Fatalf("%+v", st)
	}
	st = dnsStabilityFrom([]dnsTry{{"blockpage", 5}, {"malformed", 5}, {"timeout", 5}})
	if st.Class != "failed" || st.Ok != 0 || st.LossPct != 100 {
		t.Fatalf("%+v", st)
	}
}

// stubReply replaces the real largest-reply probe so rank tests never touch a network.
func stubReply(t *testing.T) *atomic.Int64 {
	t.Helper()
	old := replyStepFn
	var n atomic.Int64
	replyStepFn = func(ip string, buf int, to time.Duration) replyStep {
		n.Add(1)
		return replyStep{kind: "valid", size: 1500, buf: buf}
	}
	t.Cleanup(func() { replyStepFn = old })
	return &n
}

func dnsOpen(ip, verdict string, lat int64) Result {
	return Result{IP: ip, Port: 53, Open: true, Mode: "dns", Verdict: verdict, LatencyMs: lat}
}

// A fast-but-flaky resolver ranks below a slower stable one; only
// clean/answered resolvers are tested.
func TestRankDNSOrderAndEligibility(t *testing.T) {
	old := dnsTryFn
	defer func() { dnsTryFn = old }()
	stubReply(t)
	var tested sync.Map
	dnsTryFn = func(ip, domain string, c controlSet, to time.Duration) dnsTry {
		tested.Store(ip, true)
		switch ip {
		case "1.1.1.1": // fast but flaky
			if _, seen := tested.LoadOrStore("flaky-seen", true); !seen {
				return dnsTry{"ok", 5}
			}
			return dnsTry{"timeout", 400}
		case "2.2.2.2": // slower, stable
			return dnsTry{"ok", 80}
		}
		return dnsTry{"ok", 1}
	}
	open := []Result{dnsOpen("1.1.1.1", "clean", 5), dnsOpen("2.2.2.2", "clean", 90), dnsOpen("3.3.3.3", "hijacked", 1), dnsOpen("4.4.4.4", "answered", 70)}
	all := append([]Result(nil), open...)
	rankDNS(open, all, testControl, "example.com", scanConfig{repeat: 5, timeout: time.Second})
	if _, ok := tested.Load("3.3.3.3"); ok {
		t.Fatal("a hijacked resolver was re-tested")
	}
	var r1, r2 *Result
	for i := range open {
		switch open[i].IP {
		case "1.1.1.1":
			r1 = &open[i]
		case "2.2.2.2":
			r2 = &open[i]
		}
	}
	if r1.Stability == nil || r2.Stability == nil || r1.Stability.Class != "unstable" || r2.Stability.Class != "stable" {
		t.Fatalf("classes wrong: %+v %+v", r1.Stability, r2.Stability)
	}
	if r2.Rank >= r1.Rank {
		t.Fatalf("stable rank %d must beat flaky rank %d", r2.Rank, r1.Rank)
	}
	if open[len(open)-1].IP != "3.3.3.3" || open[len(open)-1].Stability != nil {
		t.Fatalf("untested resolver must be last/unranked: %+v", open[len(open)-1])
	}
	if all[0].Stability == nil {
		t.Fatal("stability not copied into the verdicts list")
	}
}

func TestRankDNSCapAndOff(t *testing.T) {
	old := dnsTryFn
	defer func() { dnsTryFn = old }()
	stubReply(t)
	var calls atomic.Int64
	dnsTryFn = func(ip, d string, c controlSet, to time.Duration) dnsTry { calls.Add(1); return dnsTry{"ok", 10} }
	var open []Result
	for i := 0; i < 250; i++ {
		open = append(open, dnsOpen(fmt.Sprintf("9.9.%d.%d", i/200, i%200+1), "clean", int64(i)))
	}
	rankDNS(open, nil, testControl, "example.com", scanConfig{repeat: 1})
	if calls.Load() != 0 {
		t.Fatalf("-repeat 1 must turn it off, made %d queries", calls.Load())
	}
	rankDNS(open, nil, testControl, "example.com", scanConfig{repeat: 5, timeout: time.Second})
	if calls.Load() != 200*3 {
		t.Fatalf("queries = %d, want 600 (cap 200 resolvers × 3)", calls.Load())
	}
	ranked := 0
	for _, r := range open {
		if r.Stability != nil {
			ranked++
		}
	}
	if ranked != 200 {
		t.Fatalf("ranked %d, want 200", ranked)
	}
}

// Ctrl+C stops it; resolvers not fully measured stay unranked.
func TestRankDNSInterrupt(t *testing.T) {
	old := dnsTryFn
	defer func() { dnsTryFn = old }()
	stubReply(t)
	defer resetInterrupted()
	var calls atomic.Int64
	dnsTryFn = func(ip, d string, c controlSet, to time.Duration) dnsTry {
		if calls.Add(1) == 10 {
			syscall.Kill(syscall.Getpid(), syscall.SIGINT)
			time.Sleep(100 * time.Millisecond)
		}
		return dnsTry{"ok", 10}
	}
	var open []Result
	for i := 0; i < 60; i++ {
		open = append(open, dnsOpen(fmt.Sprintf("8.8.8.%d", i+1), "clean", int64(i)))
	}
	rankDNS(open, nil, testControl, "example.com", scanConfig{repeat: 5, timeout: time.Second})
	if !wasInterrupted() {
		t.Fatal("interrupt flag not set")
	}
	if calls.Load() >= 180 {
		t.Fatalf("did not stop: %d queries", calls.Load())
	}
	for _, r := range open {
		if r.Stability != nil && r.Stability.Samples != 3 {
			t.Fatalf("partially measured resolver was ranked: %+v", r.Stability)
		}
	}
}

// ---------- v7.2: largest DNS reply received ----------

func ednsOf(req []byte) int { // advertised EDNS buffer from the OPT record
	return int(binary.BigEndian.Uint16(req[len(req)-8 : len(req)-6]))
}

// replyOfSize builds a valid reply (question echoed, DNSKEY record padded)
// of exactly `size` bytes.
func replyOfSize(req []byte, size int) []byte {
	r := append([]byte(nil), req[:17]...) // header + ". DNSKEY IN"
	r[2], r[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(r[6:8], 1)
	binary.BigEndian.PutUint16(r[10:12], 0)
	rdlen := size - len(r) - 11
	r = append(r, 0x00, 0, 48, 0, 1, 0, 0, 0, 60)
	r = binary.BigEndian.AppendUint16(r, uint16(rdlen))
	return append(r, make([]byte, rdlen)...)
}

func replyTC(req []byte) []byte {
	r := append([]byte(nil), req[:17]...)
	r[2], r[3] = 0x83, 0x80
	binary.BigEndian.PutUint16(r[6:8], 0)
	binary.BigEndian.PutUint16(r[10:12], 0)
	return r
}

func replyFORMERR(req []byte) []byte {
	r := append([]byte(nil), req[:12]...)
	r[2], r[3] = 0x81, 0x81
	binary.BigEndian.PutUint16(r[4:6], 0)
	binary.BigEndian.PutUint16(r[10:12], 0)
	return r
}

func replyBADVERS(req []byte) []byte {
	r := append([]byte(nil), req[:17]...)
	r[2], r[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(r[6:8], 0)
	binary.BigEndian.PutUint16(r[10:12], 1)
	return append(r, 0, 0, 41, 0x10, 0, 1, 0, 0, 0, 0, 0) // OPT, ext-rcode 1 => BADVERS(16)
}

func replyRCODE(req []byte, rc byte) []byte {
	r := replyTC(req)
	r[2], r[3] = 0x81, 0x80|rc
	return r
}

func TestBuildDNSQueryEDNSParametrized(t *testing.T) {
	old := buildDNSQueryType("example.com", 1, true)
	if binary.BigEndian.Uint16(old[len(old)-8:len(old)-6]) != 1232 {
		t.Fatal("buildDNSQueryType must keep advertising 1232")
	}
	q := buildDNSQueryTypeEDNS(".", 48, true, 4096)
	if ednsOf(q) != 4096 || q[12] != 0 || binary.BigEndian.Uint16(q[13:15]) != 48 || q[len(q)-4] != 0x80 || binary.BigEndian.Uint16(q[10:12]) != 1 {
		t.Fatalf("bad root DNSKEY query: % x", q)
	}
	if plain := buildDNSQueryTypeEDNS("example.com", 1, false, 4096); binary.BigEndian.Uint16(plain[10:12]) != 0 {
		t.Fatal("no OPT expected when dnssec=false")
	}
}

func TestFullRcodeSeesBADVERS(t *testing.T) {
	q := buildDNSQueryTypeEDNS(".", 48, true, 4096)
	if rc, ok := fullRcode(replyBADVERS(q)); !ok || rc != 16 {
		t.Fatalf("rcode=%d ok=%v, want 16", rc, ok)
	}
	if rc, ok := fullRcode(replyRCODE(q, 5)); !ok || rc != 5 {
		t.Fatalf("rcode=%d ok=%v, want 5", rc, ok)
	}
}

func TestClassifyReplyTable(t *testing.T) {
	v := func(size, buf int, tc bool) replyStep { return replyStep{kind: "valid", size: size, buf: buf, tc: tc} }
	to := func(buf int) replyStep { return replyStep{kind: "timeout", buf: buf} }
	cases := []struct {
		name   string
		steps  []replyStep
		class  string
		reason string
	}{
		{"large", []replyStep{v(1800, 4096, false)}, "large-ok", ""},
		{"exactly 1232 is large", []replyStep{v(1232, 4096, false)}, "large-ok", ""},
		{"1231 is small", []replyStep{v(1231, 4096, false)}, "small-only", "reply-below-1232"},
		{"TC=1", []replyStep{v(300, 4096, true)}, "small-only", "truncated-TC=1"},
		{"big timed out, small answered", []replyStep{to(4096), v(900, 1232, false)}, "small-only", "bigger-size-timed-out-smaller-answered"},
		{"big timed out, mid size gives a large reply", []replyStep{to(4096), v(1300, 1232, false)}, "large-ok", ""},
		{"all silent", []replyStep{to(4096), to(1232), to(512)}, "unknown", "no-reply"},
		{"FORMERR", []replyStep{{kind: "formerr", rcode: 1, buf: 4096}}, "unknown", "edns-rejected"},
		{"BADVERS", []replyStep{{kind: "formerr", rcode: 16, buf: 4096}}, "unknown", "edns-rejected"},
		{"local error", []replyStep{{kind: "local-error", buf: 4096}}, "unknown", "local-error"},
		{"REFUSED says nothing about size", []replyStep{{kind: "rcode", rcode: 5, buf: 4096}}, "unknown", "error-rcode-5"},
		{"malformed", []replyStep{{kind: "malformed", buf: 4096}}, "unknown", "malformed-reply"},
	}
	for _, c := range cases {
		got := classifyReply(c.steps)
		if got.Class != c.class || got.Reason != c.reason {
			t.Errorf("%s: %q/%q, want %q/%q", c.name, got.Class, got.Reason, c.class, c.reason)
		}
		if got.Direction != "reply-path-only" || got.Query != ". DNSKEY DO=1 AD=1" {
			t.Errorf("%s: direction/query missing: %+v", c.name, got)
		}
	}
}

func TestReplyProbeLocalServers(t *testing.T) {
	cases := []struct {
		name    string
		h       func(pc net.PacketConn, a net.Addr, q []byte)
		class   string
		maxB    int
		queries int
	}{
		{"large reply (1800 B)", func(pc net.PacketConn, a net.Addr, q []byte) { pc.WriteTo(replyOfSize(q, 1800), a) }, "large-ok", 1800, 1},
		{"reply is not cut: 8000 B datagram is recorded whole", func(pc net.PacketConn, a net.Addr, q []byte) { pc.WriteTo(replyOfSize(q, 8000), a) }, "large-ok", 8000, 1},
		{"small valid reply (900 B)", func(pc net.PacketConn, a net.Addr, q []byte) { pc.WriteTo(replyOfSize(q, 900), a) }, "small-only", 900, 1},
		{"TC=1", func(pc net.PacketConn, a net.Addr, q []byte) { pc.WriteTo(replyTC(q), a) }, "small-only", 17, 1},
		{"FORMERR", func(pc net.PacketConn, a net.Addr, q []byte) { pc.WriteTo(replyFORMERR(q), a) }, "unknown", 0, 1},
		{"BADVERS", func(pc net.PacketConn, a net.Addr, q []byte) { pc.WriteTo(replyBADVERS(q), a) }, "unknown", 0, 1},
		{"REFUSED", func(pc net.PacketConn, a net.Addr, q []byte) { pc.WriteTo(replyRCODE(q, 5), a) }, "unknown", 0, 1},
		{"big size times out, smaller size answers (1000 B)", func(pc net.PacketConn, a net.Addr, q []byte) {
			if ednsOf(q) >= 4096 {
				return
			}
			pc.WriteTo(replyOfSize(q, 1000), a)
		}, "small-only", 1000, 2},
		{"big size times out, 1232 returns a large reply", func(pc net.PacketConn, a net.Addr, q []byte) {
			if ednsOf(q) >= 4096 {
				return
			}
			pc.WriteTo(replyOfSize(q, 1300), a)
		}, "large-ok", 1300, 2},
		{"all silent", func(pc net.PacketConn, a net.Addr, q []byte) {}, "unknown", 0, 3},
		{"unrelated datagrams are ignored until the right one", func(pc net.PacketConn, a net.Addr, q []byte) {
			wrongID := replyOfSize(q, 1500)
			wrongID[0] ^= 0xff
			pc.WriteTo(wrongID, a)
			wrongQ := replyOfSize(q, 1500)
			wrongQ[13] = 0x00
			wrongQ[14] = 0x01 // question type changed (A, not DNSKEY)
			pc.WriteTo(wrongQ, a)
			notResp := replyOfSize(q, 1500)
			notResp[2] &^= 0x80 // QR=0
			pc.WriteTo(notResp, a)
			pc.WriteTo(replyOfSize(q, 1400), a)
		}, "large-ok", 1400, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fakeDNS(t, c.h)
			res, ok := replyProbe("127.0.0.1", 300*time.Millisecond, func() bool { return false })
			if !ok {
				t.Fatal("not completed")
			}
			if res.Class != c.class || res.MaxReplyBytes != c.maxB || res.Queries != c.queries {
				t.Fatalf("class=%q(%s) max=%d queries=%d; want %q %d %d", res.Class, res.Reason, res.MaxReplyBytes, res.Queries, c.class, c.maxB, c.queries)
			}
			if res.Queries > 3 {
				t.Fatalf("%d queries: the limit is 3", res.Queries)
			}
		})
	}
}

func TestReplyProbeFreshIDAndDescending(t *testing.T) {
	var mu sync.Mutex
	var ids []uint16
	var bufs []int
	fakeDNS(t, func(pc net.PacketConn, a net.Addr, q []byte) {
		mu.Lock()
		ids = append(ids, binary.BigEndian.Uint16(q[:2]))
		bufs = append(bufs, ednsOf(q))
		mu.Unlock()
	})
	replyProbe("127.0.0.1", 150*time.Millisecond, func() bool { return false })
	mu.Lock()
	defer mu.Unlock()
	if len(bufs) != 3 || bufs[0] != 4096 || bufs[1] != 1232 || bufs[2] != 512 {
		t.Fatalf("buffers tried: %v, want 4096,1232,512", bufs)
	}
	if ids[0] == ids[1] || ids[1] == ids[2] || ids[0] == ids[2] {
		t.Logf("repeated ID (1 in 65536): %v", ids)
	}
}

func TestReplyProbeInterrupted(t *testing.T) {
	old := replyStepFn
	defer func() { replyStepFn = old }()
	var n int
	replyStepFn = func(ip string, b int, to time.Duration) replyStep { n++; return replyStep{kind: "timeout", buf: b} }
	if _, ok := replyProbe("1.1.1.1", time.Second, func() bool { return n >= 1 }); ok {
		t.Fatal("an interrupted probe must report not-completed")
	}
}

func st(loss, jitter float64, med int64, class string) Stability {
	s := Stability{LossPct: loss, JitterMs: jitter, MedianMs: med}
	if class != "" {
		s.ReplySize = &ReplySize{Class: class}
	}
	return s
}

// DNS order: loss, then reply class (large-ok > small-only > unknown),
// then jitter, then median.
func TestDNSRankingKeys(t *testing.T) {
	cases := []struct {
		name string
		a, b Stability
	}{
		{"loss beats class", st(0, 50, 50, "small-only"), st(33, 1, 1, "large-ok")},
		{"class beats jitter and median", st(0, 90, 300, "large-ok"), st(0, 1, 5, "small-only")},
		{"small-only above unknown", st(0, 90, 300, "small-only"), st(0, 1, 5, "unknown")},
		{"large-ok above unknown", st(0, 90, 300, "large-ok"), st(0, 1, 5, "unknown")},
		{"jitter after class", st(0, 2, 300, "large-ok"), st(0, 9, 5, "large-ok")},
		{"median last", st(0, 2, 40, "small-only"), st(0, 2, 90, "small-only")},
	}
	for _, c := range cases {
		a, b := c.a, c.b
		if !stabilityLess(&a, &b) || stabilityLess(&b, &a) {
			t.Errorf("%s: a must rank strictly above b", c.name)
		}
	}
}

// IP/SNI results have no reply class: their order is exactly loss → jitter → median, as before.
func TestIPSNIRankingUnchanged(t *testing.T) {
	list := []Stability{st(0, 9, 10, ""), st(20, 1, 1, ""), st(0, 2, 90, ""), st(0, 2, 40, ""), st(0, 9, 5, "")}
	sort.SliceStable(list, func(i, j int) bool { return stabilityLess(&list[i], &list[j]) })
	want := [][3]float64{{0, 2, 40}, {0, 2, 90}, {0, 9, 5}, {0, 9, 10}, {20, 1, 1}}
	for i, w := range want {
		if list[i].LossPct != w[0] || list[i].JitterMs != w[1] || float64(list[i].MedianMs) != w[2] {
			t.Fatalf("pos %d = %+v, want %v", i, list[i], w)
		}
	}
}

// End to end: ranking, copy into all, JSON fields, best order.
func TestRankDNSReplySizeEndToEnd(t *testing.T) {
	oldT, oldR := dnsTryFn, replyStepFn
	defer func() { dnsTryFn, replyStepFn = oldT, oldR }()
	dnsTryFn = func(ip, d string, c controlSet, to time.Duration) dnsTry { return dnsTry{"ok", 20} }
	replyStepFn = func(ip string, buf int, to time.Duration) replyStep {
		switch ip {
		case "7.7.7.1":
			return replyStep{kind: "valid", size: 1800, buf: buf}
		case "7.7.7.2":
			return replyStep{kind: "valid", size: 700, buf: buf}
		}
		return replyStep{kind: "timeout", buf: buf}
	}
	open := []Result{dnsOpen("7.7.7.3", "clean", 1), dnsOpen("7.7.7.2", "clean", 5), dnsOpen("7.7.7.1", "clean", 90)}
	all := append([]Result(nil), open...)
	rankDNS(open, all, testControl, "example.com", scanConfig{repeat: 5, timeout: time.Second})
	var order []string
	for _, r := range open {
		order = append(order, r.IP)
	}
	if order[0] != "7.7.7.1" || order[1] != "7.7.7.2" || order[2] != "7.7.7.3" {
		t.Fatalf("order %v, want large-ok, small-only, unknown", order)
	}
	for _, r := range all {
		if r.Stability == nil || r.Stability.ReplySize == nil {
			t.Fatalf("all[] record of %s lacks the reply-size result", r.IP)
		}
	}
	b, _ := json.Marshal(open[0])
	for _, k := range []string{`"reply_size"`, `"max_reply_bytes":1800`, `"class":"large-ok"`, `"direction":"reply-path-only"`} {
		if !strings.Contains(string(b), k) {
			t.Fatalf("JSON lacks %s: %s", k, b)
		}
	}
	// best.txt order comes from the ranking, one bare IP per line
	var lines []string
	for _, r := range bestList(open, 20) {
		lines = append(lines, bestLine(r))
	}
	if strings.Join(lines, ",") != "7.7.7.1,7.7.7.2,7.7.7.3" {
		t.Fatalf("best order %v", lines)
	}
}

// -repeat 1 means no reply-size queries either; at most 3 per resolver.
func TestReplyOffAndBudget(t *testing.T) {
	old := dnsTryFn
	defer func() { dnsTryFn = old }()
	dnsTryFn = func(ip, d string, c controlSet, to time.Duration) dnsTry { return dnsTry{"ok", 10} }
	oldR := replyStepFn
	defer func() { replyStepFn = oldR }()
	var n atomic.Int64
	replyStepFn = func(ip string, b int, to time.Duration) replyStep {
		n.Add(1)
		return replyStep{kind: "timeout", buf: b}
	}
	var open []Result
	for i := 0; i < 260; i++ {
		open = append(open, dnsOpen(fmt.Sprintf("6.6.%d.%d", i/200, i%200+1), "clean", int64(i)))
	}
	rankDNS(open, nil, testControl, "example.com", scanConfig{repeat: 1, timeout: time.Second})
	if n.Load() != 0 {
		t.Fatalf("-repeat 1 made %d reply-size queries", n.Load())
	}
	rankDNS(open, nil, testControl, "example.com", scanConfig{repeat: 5, timeout: time.Second})
	if n.Load() != 200*3 {
		t.Fatalf("%d reply-size queries; want exactly 200 resolvers × 3 (all silent)", n.Load())
	}
}
