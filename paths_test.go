package main

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func udpServer(t *testing.T, handler func(pc net.PacketConn, addr net.Addr, req []byte)) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			handler(pc, a, append([]byte(nil), buf[:n]...))
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func vnReply(req []byte) []byte {
	dl := int(req[5])
	dcid := req[6 : 6+dl]
	sl := int(req[6+dl])
	scid := req[7+dl : 7+dl+sl]
	r := []byte{0x80, 0, 0, 0, 0, byte(len(scid))}
	r = append(r, scid...)
	r = append(r, byte(len(dcid)))
	r = append(r, dcid...)
	return append(r, 0, 0, 0, 1) // supported version 1
}

func TestQUICPacketShape(t *testing.T) {
	pkt, dcid, scid := buildQUICVN()
	if len(pkt) < 1200 || pkt[0]&0x80 == 0 || len(dcid) != 8 || len(scid) != 8 {
		t.Fatalf("bad QUIC probe: len=%d", len(pkt))
	}
	v := binary.BigEndian.Uint32(pkt[1:5])
	if v&0x0f0f0f0f != 0x0a0a0a0a {
		t.Fatalf("version %08x is not a reserved grease version", v)
	}
}

func TestUDPProbeQUICAnswered(t *testing.T) {
	port := udpServer(t, func(pc net.PacketConn, a net.Addr, req []byte) { pc.WriteTo(vnReply(req), a) })
	v, _ := udpProbe("127.0.0.1", port, "quic", time.Second)
	if v != "answered" {
		t.Fatalf("got %q", v)
	}
}

func TestUDPProbeQUICRejectsWrongReply(t *testing.T) {
	port := udpServer(t, func(pc net.PacketConn, a net.Addr, req []byte) {
		r := vnReply(req)
		r[6] ^= 0xff // wrong connection id
		pc.WriteTo(r, a)
		pc.WriteTo([]byte("garbage"), a)
	})
	v, _ := udpProbe("127.0.0.1", port, "quic", 400*time.Millisecond)
	if v != "no-answer" {
		t.Fatalf("a wrong/garbage reply was accepted: %q", v)
	}
}

func TestUDPProbeDNSAnsweredNeedsMatchingID(t *testing.T) {
	good := udpServer(t, func(pc net.PacketConn, a net.Addr, req []byte) {
		r := append([]byte(nil), req...)
		r[2] |= 0x80
		pc.WriteTo(r, a)
	})
	if v, _ := udpProbe("127.0.0.1", good, "dns", time.Second); v != "answered" {
		t.Fatalf("got %q", v)
	}
	bad := udpServer(t, func(pc net.PacketConn, a net.Addr, req []byte) {
		r := append([]byte(nil), req...)
		r[2] |= 0x80
		r[0] ^= 0xff
		pc.WriteTo(r, a)
	})
	if v, _ := udpProbe("127.0.0.1", bad, "dns", 400*time.Millisecond); v != "no-answer" {
		t.Fatalf("wrong txid accepted: %q", v)
	}
}

func TestUDPProbeSilentIsNoAnswerNotClosed(t *testing.T) {
	port := udpServer(t, func(pc net.PacketConn, a net.Addr, req []byte) {})
	if v, _ := udpProbe("127.0.0.1", port, "quic", 300*time.Millisecond); v != "no-answer" {
		t.Fatalf("silent server: %q", v)
	}
}

func TestUDPProbeICMPUnreachable(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close() // nothing listens: the kernel answers ICMP port-unreachable
	if v, _ := udpProbe("127.0.0.1", port, "dns", time.Second); v != "icmp-unreachable" {
		t.Fatalf("got %q", v)
	}
}

func TestTCPPathVerdicts(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	if v, _ := tcpProbeFn("127.0.0.1", port, time.Second); v != "accepted" {
		t.Fatalf("got %q", v)
	}
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	p2 := l2.Addr().(*net.TCPAddr).Port
	l2.Close()
	if v, _ := tcpProbeFn("127.0.0.1", p2, time.Second); v != "refused" {
		t.Fatalf("got %q", v)
	}
}

func TestOnePer24AndSummarize(t *testing.T) {
	got := onePer24([]string{"1.2.3.4", "1.2.3.9", "1.2.4.1", "1.2.3.77"}, 10)
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	sp := pathProbeSpec{"udp", 443, "quic"}
	ok := func(v string) tryRec { return tryRec{verdict: v, ms: 10} }
	if o := summarizeProbe(sp, []tryRec{ok("answered"), ok("no-answer"), ok("answered")}); !o.Confirmed || o.Flaky {
		t.Fatalf("2/3 must be confirmed: %+v", o)
	}
	if o := summarizeProbe(sp, []tryRec{ok("answered"), ok("no-answer"), ok("no-answer")}); o.Confirmed || !o.Flaky {
		t.Fatalf("1/3 must be flaky: %+v", o)
	}
	if o := summarizeProbe(sp, []tryRec{ok("no-answer"), ok("no-answer"), ok("no-answer")}); o.Confirmed || o.Flaky || o.Verdict != "no-answer" {
		t.Fatalf("0/3: %+v", o)
	}
}

// End to end on localhost with fake probes: positives get repeated and
// escalated, silent IPs are dropped, and the report files are written.
func TestRunPathProbeEndToEnd(t *testing.T) {
	oldT, oldU, oldE := tcpProbeFn, udpProbeFn, escalateFn
	defer func() { tcpProbeFn, udpProbeFn, escalateFn = oldT, oldU, oldE }()
	tcpProbeFn = func(ip string, port int, to time.Duration) (string, int64) {
		if ip == "5.5.5.5" && port == 443 {
			return "accepted", 12
		}
		return "no-answer", 0
	}
	udpProbeFn = func(ip string, port int, svc string, to time.Duration) (string, int64) {
		if ip == "5.5.5.5" && svc == "quic" {
			return "answered", 30
		}
		return "no-answer", 0
	}
	escalateFn = func(ip string, sp pathProbeSpec, to time.Duration) string { return "tls-ok" }
	probes := pathProbeSet(false, true, nil)
	recs := runPathProbe([]string{"5.5.5.5", "6.6.6.6"}, map[string]string{"5.5.5.5": "Test"}, probes, scanConfig{workers: 4, timeout: time.Second}, 300)
	if len(recs) != 1 || recs[0].IP != "5.5.5.5" || recs[0].Confirmed != 2 {
		t.Fatalf("recs=%+v", recs)
	}
	var sawTLS bool
	for _, p := range recs[0].Probes {
		if p.Escalated == "tls-ok" {
			sawTLS = true
		}
	}
	if !sawTLS {
		t.Fatalf("escalation result missing: %+v", recs[0].Probes)
	}
	out := filepath.Join(t.TempDir(), "p")
	printPathReport(recs, probes, map[string]bool{"udp/443": true}, out)
	b, err := os.ReadFile(out + "-best.txt")
	if err != nil || !strings.Contains(string(b), "5.5.5.5 ") {
		t.Fatalf("best file: %v %q", err, b)
	}
	if _, err := os.Stat(out + ".json"); err != nil {
		t.Fatal(err)
	}
}
