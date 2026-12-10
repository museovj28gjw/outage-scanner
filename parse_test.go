package main

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// cannedDNSResponse builds a fake DNS reply for "example.com" with one
// A answer (93.184.216.34), using a compression pointer for the answer name.
func cannedDNSResponse() []byte {
	var b []byte
	b = append(b, 0x12, 0x34) // ID
	b = append(b, 0x81, 0x80) // flags: response, NOERROR
	b = append(b, 0x00, 0x01) // QDCOUNT = 1
	b = append(b, 0x00, 0x01) // ANCOUNT = 1
	b = append(b, 0x00, 0x00) // NSCOUNT = 0
	b = append(b, 0x00, 0x00) // ARCOUNT = 0
	b = append(b, 7)          // "example"
	b = append(b, []byte("example")...)
	b = append(b, 3) // "com"
	b = append(b, []byte("com")...)
	b = append(b, 0x00)                   // end of name
	b = append(b, 0x00, 0x01)             // QTYPE = A
	b = append(b, 0x00, 0x01)             // QCLASS = IN
	b = append(b, 0xC0, 0x0C)             // answer name: pointer to offset 12
	b = append(b, 0x00, 0x01)             // TYPE = A
	b = append(b, 0x00, 0x01)             // CLASS = IN
	b = append(b, 0x00, 0x00, 0x00, 0x3C) // TTL = 60
	b = append(b, 0x00, 0x04)             // RDLENGTH = 4
	b = append(b, 93, 184, 216, 34)       // RDATA
	return b
}

func TestParseDNSResponse(t *testing.T) {
	rcode, answers, ips, err := parseDNSResponse(cannedDNSResponse())
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if rcode != 0 {
		t.Fatalf("rcode = %d, want 0", rcode)
	}
	if answers != 1 {
		t.Fatalf("answers = %d, want 1", answers)
	}
	if len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("ips = %v, want [93.184.216.34]", ips)
	}
}

func TestParseDNSResponseRefused(t *testing.T) {
	// Same packet, but flags = REFUSED (0x8185) and no answers.
	pkt := cannedDNSResponse()
	pkt[3] = 0x85
	binary.BigEndian.PutUint16(pkt[6:8], 0)
	rcode, answers, ips, err := parseDNSResponse(pkt)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if rcode != 5 {
		t.Fatalf("rcode = %d, want 5 (REFUSED)", rcode)
	}
	if answers != 0 || len(ips) != 0 {
		t.Fatalf("answers = %d ips = %v, want 0 / empty", answers, ips)
	}
}

func TestExpandCIDR(t *testing.T) {
	ips, err := expandCIDR("10.0.0.0/30")
	if err != nil {
		t.Fatal(err)
	}
	// /30 has 4 addresses; network + broadcast are skipped -> 2 left.
	if len(ips) != 2 || ips[0] != "10.0.0.1" || ips[1] != "10.0.0.2" {
		t.Fatalf("ips = %v, want [10.0.0.1 10.0.0.2]", ips)
	}
}

func TestExpandCIDRHostIP(t *testing.T) {
	// v4: a host IP must be masked to the network address first.
	// 1.2.3.5/30 is the range .4-.7; usable hosts are .5 and .6.
	ips, err := expandCIDR("1.2.3.5/30")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 || ips[0] != "1.2.3.5" || ips[1] != "1.2.3.6" {
		t.Fatalf("ips = %v, want [1.2.3.5 1.2.3.6]", ips)
	}
	// A /24 given as a host IP must not leak outside the range.
	ips, err = expandCIDR("1.2.3.200/24")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 254 || ips[0] != "1.2.3.1" || ips[253] != "1.2.3.254" {
		t.Fatalf("len = %d first = %s last = %s, want 254 / 1.2.3.1 / 1.2.3.254", len(ips), ips[0], ips[len(ips)-1])
	}
}

func TestExpandCIDRIPv6(t *testing.T) {
	// IPv6 must be a clear error, never a panic.
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("IPv6 CIDR panicked: %v", r)
		}
	}()
	if _, err := expandCIDR("2001:db8::/126"); err == nil {
		t.Fatal("IPv6 CIDR must return an error")
	}
}

func TestExpandCIDRTooBig(t *testing.T) {
	// The size guard must fire BEFORE building the list: a /8 must be
	// refused fast, without allocating 16M strings.
	start := time.Now()
	if _, err := expandCIDR("10.0.0.0/8"); err == nil {
		t.Fatal("/8 must be refused")
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("/8 guard took %v, want < 100ms (guard must run before allocation)", d)
	}
}

func TestSampleRanges(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ranges.txt")
	if err := os.WriteFile(p, []byte("# comment\n10.0.0.0/30\n10.0.1.0/30\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ips, err := sampleRanges(p, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	// v4 is stratified: a 3-IP sample from two /30 ranges must contain
	// IPs from BOTH ranges (v3 took all 3 from the first range in file
	// order). The exact order is quota-then-round-robin, so check the set.
	if len(ips) != 3 {
		t.Fatalf("ips = %v, want 3", ips)
	}
	want := map[string]bool{"10.0.0.1": true, "10.0.0.2": true, "10.0.1.1": true}
	for _, ip := range ips {
		if !want[ip] {
			t.Fatalf("ips = %v, unexpected IP %s", ips, ip)
		}
		delete(want, ip)
	}
	if len(want) != 0 {
		t.Fatalf("ips = %v, missing %v", ips, want)
	}
}

// cannedDNSResponseFull builds a reply with an A answer, an AAAA answer,
// a TXT answer, the AD bit set, and an OPT record in the additional section.
func cannedDNSResponseFull() []byte {
	var b []byte
	b = append(b, 0x12, 0x34) // ID
	b = append(b, 0x81, 0xA0) // flags: response, NOERROR, AD bit set
	b = append(b, 0x00, 0x01) // QDCOUNT = 1
	b = append(b, 0x00, 0x03) // ANCOUNT = 3
	b = append(b, 0x00, 0x00) // NSCOUNT = 0
	b = append(b, 0x00, 0x01) // ARCOUNT = 1 (OPT)
	b = append(b, 7)          // "example"
	b = append(b, []byte("example")...)
	b = append(b, 3) // "com"
	b = append(b, []byte("com")...)
	b = append(b, 0x00)                   // end of name
	b = append(b, 0x00, 0x01)             // QTYPE = A
	b = append(b, 0x00, 0x01)             // QCLASS = IN
	b = append(b, 0xC0, 0x0C)             // answer 1 name: pointer
	b = append(b, 0x00, 0x01)             // TYPE = A
	b = append(b, 0x00, 0x01)             // CLASS = IN
	b = append(b, 0x00, 0x00, 0x00, 0x3C) // TTL = 60
	b = append(b, 0x00, 0x04)             // RDLENGTH = 4
	b = append(b, 93, 184, 216, 34)       // RDATA
	b = append(b, 0xC0, 0x0C)             // answer 2 name: pointer
	b = append(b, 0x00, 0x1C)             // TYPE = AAAA (28)
	b = append(b, 0x00, 0x01)             // CLASS = IN
	b = append(b, 0x00, 0x00, 0x00, 0x3C) // TTL = 60
	b = append(b, 0x00, 0x10)             // RDLENGTH = 16
	b = append(b, 0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01,
		0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46)
	b = append(b, 0xC0, 0x0C)             // answer 3 name: pointer
	b = append(b, 0x00, 0x10)             // TYPE = TXT (16)
	b = append(b, 0x00, 0x01)             // CLASS = IN
	b = append(b, 0x00, 0x00, 0x00, 0x3C) // TTL = 60
	b = append(b, 0x00, 0x0C)             // RDLENGTH = 12
	b = append(b, 0x0B)                   // TXT length 11
	b = append(b, []byte("v=spf1 -all")...)
	b = append(b, 0x00)                   // additional: root name
	b = append(b, 0x00, 0x29)             // TYPE = OPT (41)
	b = append(b, 0x04, 0xD0)             // CLASS = UDP size 1232
	b = append(b, 0x00, 0x00, 0x80, 0x00) // TTL: DO bit set
	b = append(b, 0x00, 0x00)             // RDLEN = 0
	return b
}

func TestParseDNSResponseFull(t *testing.T) {
	r, err := parseDNSResponseFull(cannedDNSResponseFull())
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if r.rcode != 0 || r.answers != 3 {
		t.Fatalf("rcode=%d answers=%d, want 0/3", r.rcode, r.answers)
	}
	if len(r.a) != 1 || r.a[0] != "93.184.216.34" {
		t.Fatalf("a = %v, want [93.184.216.34]", r.a)
	}
	if len(r.aaaa) != 1 || r.aaaa[0] != "2606:2800:220:1:248:1893:25c8:1946" {
		t.Fatalf("aaaa = %v, want [2606:2800:220:1:248:1893:25c8:1946]", r.aaaa)
	}
	if len(r.txt) != 1 || r.txt[0] != "v=spf1 -all" {
		t.Fatalf("txt = %v, want [v=spf1 -all]", r.txt)
	}
	if !r.ad {
		t.Fatal("ad bit not detected")
	}
	if !r.edns {
		t.Fatal("OPT record not detected")
	}
}

func TestBuildDNSQueryType(t *testing.T) {
	q := buildDNSQueryType("example.com", 28, false) // AAAA, no EDNS
	// Question section ends with QTYPE(2) + QCLASS(2); find the AAAA marker.
	if q[len(q)-4] != 0x00 || q[len(q)-3] != 0x1C {
		t.Fatalf("qtype bytes = %02x %02x, want 00 1c (AAAA)", q[len(q)-4], q[len(q)-3])
	}
	if binary.BigEndian.Uint16(q[10:12]) != 0 {
		t.Fatal("ARCOUNT must be 0 without DNSSEC")
	}
	q2 := buildDNSQueryType("example.com", 1, true) // A + EDNS/DO
	if binary.BigEndian.Uint16(q2[10:12]) != 1 {
		t.Fatal("ARCOUNT must be 1 with DNSSEC")
	}
	// The OPT record at the end: root name (00), type 0x0029, class 1232,
	// TTL with the DO bit, rdlen 0 — 11 bytes total.
	if len(q2) < 11 || q2[len(q2)-11] != 0x00 || q2[len(q2)-10] != 0x00 || q2[len(q2)-9] != 0x29 {
		t.Fatal("OPT record missing at end of query")
	}
	// Two queries must not share the same random ID every time.
	ids := map[uint16]bool{}
	for i := 0; i < 20; i++ {
		qq := buildDNSQueryType("example.com", 1, false)
		ids[binary.BigEndian.Uint16(qq[0:2])] = true
	}
	if len(ids) < 10 {
		t.Fatalf("query IDs look fixed: only %d distinct in 20 queries", len(ids))
	}
}

func TestParseQtypes(t *testing.T) {
	q, err := parseQtypes("A,AAAA,TXT")
	if err != nil || len(q) != 3 || q[0] != 1 || q[1] != 28 || q[2] != 16 {
		t.Fatalf("qtypes = %v err = %v, want [1 28 16]", q, err)
	}
	if _, err := parseQtypes("A,FOO"); err == nil {
		t.Fatal("unknown type FOO must be an error")
	}
}

func TestDNSVerdict(t *testing.T) {
	control := controlSet{ok: true, a: []string{"93.184.216.34"}}
	clean := dnsReply{rcode: 0, answers: 1, a: []string{"93.184.216.34"}}
	if v, open := dnsVerdict(clean, true, control, false); v != "clean" || !open {
		t.Fatalf("clean case: verdict=%s open=%v", v, open)
	}
	hijacked := dnsReply{rcode: 0, answers: 1, a: []string{"10.0.0.1"}}
	if v, open := dnsVerdict(hijacked, true, control, false); v != "hijacked" || !open {
		t.Fatalf("hijacked case: verdict=%s open=%v", v, open)
	}
	nx := dnsReply{rcode: 3}
	if v, open := dnsVerdict(nx, true, control, false); v != "filtered" || open {
		t.Fatalf("NXDOMAIN vs control: verdict=%s open=%v", v, open)
	}
	ref := dnsReply{rcode: 5}
	if v, _ := dnsVerdict(ref, true, control, false); v != "refused" {
		t.Fatalf("REFUSED: verdict=%s, want refused", v)
	}
	if v, open := dnsVerdict(clean, false, control, false); v != "timeout" || open {
		t.Fatalf("no reply: verdict=%s open=%v", v, open)
	}
	// No usable control: cannot call it hijacked, only open-unverified.
	noControl := controlSet{}
	if v, open := dnsVerdict(hijacked, true, noControl, false); v != "open-unverified" || !open {
		t.Fatalf("no control: verdict=%s open=%v", v, open)
	}
	// Wildcard probe answered: hijacked even if the main answer matched.
	if v, _ := dnsVerdict(clean, true, control, true); v != "hijacked" {
		t.Fatalf("wildcard: verdict=%s, want hijacked", v)
	}
}

func TestSANMatch(t *testing.T) {
	sans := []string{"example.com", "*.example.org", "other.net"}
	if sanMatch("example.com", sans) != "match" {
		t.Fatal("exact SAN must match")
	}
	if sanMatch("foo.example.org", sans) != "wildcard" {
		t.Fatal("*.example.org must wildcard-match foo.example.org")
	}
	if sanMatch("a.b.example.org", sans) != "mismatch" {
		t.Fatal("*.example.org must NOT match a.b.example.org")
	}
	if sanMatch("google.com", sans) != "mismatch" {
		t.Fatal("unrelated SNI must mismatch")
	}
	if sanMatch("EXAMPLE.COM", sans) != "match" {
		t.Fatal("SAN match must be case-insensitive")
	}
}

func containsBytes(hay, needle []byte) bool {
	for i := 0; i+len(needle) <= len(hay); i++ {
		ok := true
		for j := range needle {
			if hay[i+j] != needle[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func TestSampleRangesBidir(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ranges.txt")
	if err := os.WriteFile(p, []byte("10.0.0.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ips, err := sampleRanges(p, 4, false)
	if err != nil {
		t.Fatal(err)
	}
	// Bidirectional: first, last, second, second-last.
	want := []string{"10.0.0.1", "10.0.0.254", "10.0.0.2", "10.0.0.253"}
	if len(ips) != 4 {
		t.Fatalf("ips = %v, want 4", ips)
	}
	for i := range want {
		if ips[i] != want[i] {
			t.Fatalf("ips = %v, want %v", ips, want)
		}
	}
}

func TestRandomLabel(t *testing.T) {
	l := randomLabel()
	if len(l) != 16 {
		t.Fatalf("label length = %d, want 16", len(l))
	}
	for _, c := range l {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			t.Fatalf("label %q has a bad char %c", l, c)
		}
	}
	if l == randomLabel() && l == randomLabel() {
		t.Fatal("random labels look fixed")
	}
}

func TestLoadIPList(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "list.txt")
	if err := os.WriteFile(p, []byte("8.8.8.8\n# comment\nnot-an-ip\n1.1.1.1\n8.8.8.8\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ips, bad, err := loadIPList(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 || bad != 1 {
		t.Fatalf("ips = %v bad = %d, want 2 valid + 1 bad", ips, bad)
	}
}

// mockDoHResponse builds a DNS response for the query in q: NOERROR,
// one A (93.184.216.34) or AAAA (2606:2800:220:1:248:1893:25c8:1946)
// answer matching the query's qtype, plus an OPT record.
func mockDoHResponse(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	off := 12
	for off < len(q) && q[off] != 0 {
		off += 1 + int(q[off])
	}
	off++ // null label
	if off+4 > len(q) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(q[off : off+2])
	var resp []byte
	resp = append(resp, q[0], q[1]) // ID
	resp = append(resp, 0x81, 0x80) // flags: response, NOERROR
	resp = append(resp, 0x00, 0x01) // QDCOUNT = 1
	if qtype == 1 || qtype == 28 {
		resp = append(resp, 0x00, 0x01) // ANCOUNT = 1
	} else {
		resp = append(resp, 0x00, 0x00) // ANCOUNT = 0
	}
	resp = append(resp, 0x00, 0x00)     // NSCOUNT = 0
	resp = append(resp, 0x00, 0x01)     // ARCOUNT = 1 (OPT)
	resp = append(resp, q[12:off+4]...) // question
	if qtype == 1 || qtype == 28 {
		resp = append(resp, 0xC0, 0x0C) // answer name: pointer to question
		resp = append(resp, byte(qtype>>8), byte(qtype))
		resp = append(resp, 0x00, 0x01)             // CLASS IN
		resp = append(resp, 0x00, 0x00, 0x01, 0x2C) // TTL 300
		if qtype == 1 {
			resp = append(resp, 0x00, 0x04)
			resp = append(resp, 93, 184, 216, 34)
		} else {
			resp = append(resp, 0x00, 0x10)
			resp = append(resp, net.ParseIP("2606:2800:220:1:248:1893:25c8:1946").To16()...)
		}
	}
	resp = append(resp, 0x00)                   // OPT: root name
	resp = append(resp, 0x00, 0x29)             // type 41
	resp = append(resp, 0x04, 0xD0)             // UDP size 1232
	resp = append(resp, 0x00, 0x00, 0x00, 0x00) // extended rcode/version/flags
	resp = append(resp, 0x00, 0x00)             // RDLEN 0
	return resp
}

// mockDoHServer starts a local TLS DoH server. failHost, when non-empty,
// makes it answer 505 to requests with that Host (to exercise the
// dns.google fallback). Returns the server and a connection counter.
func mockDoHServer(t *testing.T, failHost string) (*httptest.Server, *int32) {
	t.Helper()
	var conns int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failHost != "" && r.Host == failHost {
			http.Error(w, "HTTP Version Not Supported", http.StatusHTTPVersionNotSupported)
			return
		}
		enc := r.URL.Query().Get("dns")
		q, err := base64.RawURLEncoding.DecodeString(enc)
		if err != nil {
			http.Error(w, "bad dns param", 400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(mockDoHResponse(q))
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ConnState = func(c net.Conn, s http.ConnState) {
		if s == http.StateNew {
			atomic.AddInt32(&conns, 1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &conns
}

// mockDoHPort points dohPort at a mock server's port (restored on cleanup).
func mockDoHPort(t *testing.T, srv *httptest.Server) {
	t.Helper()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("bad mock addr %q: %v", srv.Listener.Addr(), err)
	}
	old := dohPort
	dohPort = port
	t.Cleanup(func() { dohPort = old })
}

func TestDoHHostForIP(t *testing.T) {
	cases := map[string]string{
		"8.8.8.8": "dns.google", "8.8.4.4": "dns.google",
		"1.1.1.1": "cloudflare-dns.com", "1.0.0.1": "cloudflare-dns.com",
		"9.9.9.9": "dns.quad9.net", "149.112.112.112": "dns.quad9.net",
		"203.0.113.1": "dns.google",
	}
	for ip, want := range cases {
		if got := dohHostForIP(ip); got != want {
			t.Fatalf("dohHostForIP(%s) = %q, want %q", ip, got, want)
		}
	}
}

// TestDoHMockServer: checkDoH against a local DoH server must return a
// clean verdict with the mocked answers, over ONE TLS connection for
// both qtypes (connection reuse).
func TestDoHMockServer(t *testing.T) {
	srv, conns := mockDoHServer(t, "")
	mockDoHPort(t, srv)
	control := controlSet{ok: true, a: []string{"93.184.216.34"}}
	res := checkDoH("127.0.0.1", "example.com", []uint16{1, 28}, control, 5*time.Second)
	if !res.Open || res.Verdict != "clean" {
		t.Fatalf("checkDoH = open=%v verdict=%q detail=%q, want open/clean", res.Open, res.Verdict, res.Detail)
	}
	found := false
	for _, a := range res.Answers {
		if a == "93.184.216.34" {
			found = true
		}
	}
	if !found {
		t.Fatalf("answers %v do not contain 93.184.216.34", res.Answers)
	}
	if got := atomic.LoadInt32(conns); got != 1 {
		t.Fatalf("DoH used %d TLS connections for 2 qtypes, want 1 (reuse)", got)
	}
}

// TestDoHMockFallback: when the resolver's own hostname is rejected
// (505, like Quad9's dns.quad9.net for HTTP/1.1 GET), checkDoH must
// fall back to dns.google and still return a clean verdict.
func TestDoHMockFallback(t *testing.T) {
	srv, _ := mockDoHServer(t, "dns.quad9.net")
	mockDoHPort(t, srv)
	control := controlSet{ok: true, a: []string{"93.184.216.34"}}
	res := checkDoHHost("127.0.0.1", "dns.quad9.net", "example.com", []uint16{1, 28}, control, 5*time.Second)
	if !res.Open || res.Verdict != "clean" {
		t.Fatalf("checkDoH fallback = open=%v verdict=%q detail=%q, want open/clean", res.Open, res.Verdict, res.Detail)
	}
	if !contains(res.Detail, "fallback") {
		t.Fatalf("detail %q does not mention the fallback", res.Detail)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

// TestSampleRangesStratified: a 4-IP sample from three /30 ranges must
// span ALL three ranges (v3 took only from the first ranges in file order).
func TestSampleRangesStratified(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ranges.txt")
	if err := os.WriteFile(path, []byte("10.0.0.0/30\n10.0.1.0/30\n10.0.2.0/30\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ips, err := sampleRanges(path, 4, false)
	if err != nil {
		t.Fatalf("sampleRanges: %v", err)
	}
	if len(ips) != 4 {
		t.Fatalf("got %d IPs, want 4: %v", len(ips), ips)
	}
	seen := map[string]bool{}
	dup := false
	seenIP := map[string]bool{}
	for _, ip := range ips {
		parts := strings.Split(ip, ".")
		seen[strings.Join(parts[:3], ".")] = true
		if seenIP[ip] {
			dup = true
		}
		seenIP[ip] = true
	}
	if dup {
		t.Fatalf("duplicate IPs in sample: %v", ips)
	}
	if len(seen) != 3 {
		t.Fatalf("sample spans %d ranges, want 3 (stratified): %v", len(seen), ips)
	}
	// A sample larger than the file's total IPs returns all of them.
	ips, err = sampleRanges(path, 100, false)
	if err != nil {
		t.Fatalf("sampleRanges: %v", err)
	}
	if len(ips) != 6 {
		t.Fatalf("got %d IPs, want 6 (all usable): %v", len(ips), ips)
	}
}

// TestLoadResultsJSON: a results.json written by finish() must load back.
func TestLoadResultsJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "results.json")
	want := []Result{
		{IP: "1.2.3.4", Port: 53, Open: true, LatencyMs: 12, Mode: "dns", Verdict: "clean", Tag: "foreign-server"},
		{IP: "5.6.7.8", Port: 53, Open: false, LatencyMs: 2000, Mode: "dns", Verdict: "timeout"},
	}
	if err := saveJSON(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := loadResultsJSON(path)
	if err != nil {
		t.Fatalf("loadResultsJSON: %v", err)
	}
	if len(got) != 2 || got[0].Verdict != "clean" || got[0].Tag != "foreign-server" || got[1].Verdict != "timeout" {
		t.Fatalf("loaded = %+v, want the 2 saved results", got)
	}
}

// TestFinishSavesTwoFiles: finish() must write exactly two JSON files —
// <out>.json with only the open results, and <out>-verdicts.json with
// ALL results (including closed/timeout ones) — all stamped with the
// -tag label. No .txt, no CSV.
func TestFinishSavesTwoFiles(t *testing.T) {
	dir := t.TempDir()
	cfg := scanConfig{out: filepath.Join(dir, "results"), tag: "foreign-server"}
	open := []Result{
		{IP: "1.2.3.4", Port: 53, Open: true, Mode: "dns", Verdict: "clean"},
		{IP: "9.9.9.9", Port: 53, Open: true, Mode: "dns", Verdict: "hijacked"},
	}
	all := []Result{
		{IP: "1.2.3.4", Port: 53, Open: true, Mode: "dns", Verdict: "clean"},
		{IP: "5.6.7.8", Port: 53, Open: false, Mode: "dns", Verdict: "timeout"},
		{IP: "9.9.9.9", Port: 53, Open: true, Mode: "dns", Verdict: "hijacked"},
	}
	finish(open, all, 3, cfg)
	gotOpen, err := loadResultsJSON(filepath.Join(dir, "results.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(gotOpen) != 2 {
		t.Fatalf("results.json has %d entries, want 2 (open only)", len(gotOpen))
	}
	for _, r := range gotOpen {
		if !r.Open {
			t.Fatalf("results.json must hold open results only, got %+v", r)
		}
	}
	gotAll, err := loadResultsJSON(filepath.Join(dir, "results-verdicts.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(gotAll) != 3 {
		t.Fatalf("results-verdicts.json has %d entries, want 3 (all verdicts)", len(gotAll))
	}
	verdicts := map[string]bool{}
	for _, r := range gotAll {
		verdicts[r.Verdict] = true
		if r.Tag != "foreign-server" {
			t.Fatalf("result %+v missing tag", r)
		}
	}
	if !verdicts["timeout"] || !verdicts["hijacked"] || !verdicts["clean"] {
		t.Fatalf("verdicts file missing a verdict: %v", verdicts)
	}
	for _, extra := range []string{"results.txt", "results.csv", "results-verdicts.csv"} {
		if _, err := os.Stat(filepath.Join(dir, extra)); !os.IsNotExist(err) {
			t.Fatalf("finish() must not write %s", extra)
		}
	}
}

// ---------------------------------------------------------------------------
// Menu input parsing (v4): the menu must never crash on bad input —
// every answer is parsed with a default, and 0 / Enter / EOF means back.
// ---------------------------------------------------------------------------

func TestParseMenuChoice(t *testing.T) {
	if n, ok := parseMenuChoice("3", 15); !ok || n != 3 {
		t.Fatalf("parseMenuChoice(\"3\") = %d, %v, want 3, true", n, ok)
	}
	if n, ok := parseMenuChoice("0", 15); !ok || n != 0 {
		t.Fatalf("parseMenuChoice(\"0\") = %d, %v, want 0, true (0 = exit)", n, ok)
	}
	if n, ok := parseMenuChoice(" 7 ", 15); !ok || n != 7 {
		t.Fatalf("parseMenuChoice(\" 7 \") = %d, %v, want 7, true", n, ok)
	}
	for _, bad := range []string{"", "abc", "-1", "16", "1.5", "3x"} {
		if _, ok := parseMenuChoice(bad, 15); ok {
			t.Fatalf("parseMenuChoice(%q) must be invalid", bad)
		}
	}
}

func TestParseMenuInt(t *testing.T) {
	// Empty input keeps the default (press Enter).
	if n, ok := parseMenuInt("", 200, 0, 10000); !ok || n != 200 {
		t.Fatalf("parseMenuInt(\"\") = %d, %v, want 200, true", n, ok)
	}
	if n, ok := parseMenuInt("5", 200, 0, 10000); !ok || n != 5 {
		t.Fatalf("parseMenuInt(\"5\") = %d, %v, want 5, true", n, ok)
	}
	for _, bad := range []string{"abc", "-1", "10001", "2.5"} {
		if _, ok := parseMenuInt(bad, 200, 0, 10000); ok {
			t.Fatalf("parseMenuInt(%q) must be invalid", bad)
		}
	}
}

// newTestMenu builds a menuState reading from s (no terminal needed).
func newTestMenu(s string) *menuState {
	return &menuState{
		reader: bufio.NewReader(strings.NewReader(s)),
		cfg:    scanConfig{workers: 10, timeout: time.Second, out: "results", dataDir: "data"},
	}
}

func TestMenuAskChoice(t *testing.T) {
	m := newTestMenu("2\n")
	if n := m.askChoice("Pick", []string{"a", "b", "c"}); n != 2 {
		t.Fatalf("askChoice = %d, want 2", n)
	}
	// Invalid input asks again instead of crashing or exiting.
	m = newTestMenu("xx\n99\n1\n")
	if n := m.askChoice("Pick", []string{"a", "b"}); n != 1 {
		t.Fatalf("askChoice after bad input = %d, want 1", n)
	}
	// Typing 0 exits, empty input exits, EOF exits.
	m = newTestMenu("0\n")
	if n := m.askChoice("Pick", []string{"a", "b"}); n != 0 {
		t.Fatalf("askChoice(\"0\") = %d, want 0", n)
	}
	m = newTestMenu("\n")
	if n := m.askChoice("Pick", []string{"a", "b"}); n != 0 {
		t.Fatalf("askChoice(\"\") = %d, want 0", n)
	}
	m = newTestMenu("")
	if n := m.askChoice("Pick", []string{"a", "b"}); n != 0 || !m.eof {
		t.Fatalf("askChoice(EOF) = %d eof=%v, want 0/true", n, m.eof)
	}
}

func TestMenuAskIntAndBool(t *testing.T) {
	m := newTestMenu("\n")
	if n := m.askInt("Rate", 200, 0, 10000); n != 200 {
		t.Fatalf("askInt(Enter) = %d, want default 200", n)
	}
	m = newTestMenu("50\n")
	if n := m.askInt("Rate", 200, 0, 10000); n != 50 {
		t.Fatalf("askInt(\"50\") = %d, want 50", n)
	}
	m = newTestMenu("y\n")
	if !m.askBool("CSV?", false) {
		t.Fatal("askBool(\"y\") must be true")
	}
	m = newTestMenu("\n")
	if m.askBool("CSV?", true) != true {
		t.Fatal("askBool(Enter) must keep the default (true)")
	}
	m = newTestMenu("n\n")
	if m.askBool("CSV?", true) {
		t.Fatal("askBool(\"n\") must be false")
	}
}

func TestAskView(t *testing.T) {
	// "خارج" (2) remembers abroad; a second call asks nothing.
	m := newTestMenu("2\n")
	ok := m.askView()
	if !ok || m.inIran || !m.viewSet {
		t.Fatalf("askView(\"2\") = %v inIran=%v viewSet=%v, want true/false/true", ok, m.inIran, m.viewSet)
	}
	// A second call on the SAME menu asks nothing.
	if !m.askView() {
		t.Fatal("askView must not read input once the view is set")
	}
	if m.eof {
		t.Fatal("askView must not set eof when the view is already set")
	}
	// "ایران" (1) remembers Iran.
	m = newTestMenu("1\n")
	if !m.askView() || !m.inIran || !m.viewSet {
		t.Fatalf("askView(\"1\") inIran=%v viewSet=%v, want true/true", m.inIran, m.viewSet)
	}
	// 0 backs out and does not remember anything.
	m = newTestMenu("0\n")
	if m.askView() || m.viewSet {
		t.Fatal("askView(\"0\") must return false without setting the view")
	}
	// EOF backs out too.
	m = newTestMenu("")
	if m.askView() || !m.eof {
		t.Fatal("askView(EOF) must return false and set eof")
	}
}

func TestIsTerminalFile(t *testing.T) {
	// A regular file is never a terminal.
	dir := t.TempDir()
	p := filepath.Join(dir, "in.txt")
	if err := os.WriteFile(p, []byte("x\n"), 0644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isTerminalFile(f) {
		t.Fatal("a regular file must not count as a terminal")
	}
}

// ---------------------------------------------------------------------------
// resolveDataDir (menu fix): the installed data folder is found even
// when the program runs from a directory without ./data.
// ---------------------------------------------------------------------------

func TestResolveDataDir(t *testing.T) {
	// An explicit -data always wins.
	if d := resolveDataDir("/somewhere/else", true); d != "/somewhere/else" {
		t.Fatalf("explicit -data: got %q, want %q", d, "/somewhere/else")
	}
	orig := installedDataDir
	defer func() { installedDataDir = orig }()

	// A fake installed location with a data dir inside it.
	install := t.TempDir()
	installedDataDir = filepath.Join(install, "data")
	if err := os.MkdirAll(installedDataDir, 0755); err != nil {
		t.Fatal(err)
	}

	t.Run("local data wins", func(t *testing.T) {
		work := t.TempDir()
		if err := os.Mkdir(filepath.Join(work, "data"), 0755); err != nil {
			t.Fatal(err)
		}
		// dirHasDataFiles needs a real data file inside: an EMPTY ./data
		// must not shadow the installed data (see the next subtest).
		if err := os.WriteFile(filepath.Join(work, "data", "resolvers.txt"), []byte("1.1.1.1\n"), 0644); err != nil {
			t.Fatal(err)
		}
		t.Chdir(work)
		if d := resolveDataDir("data", false); d != "data" {
			t.Fatalf("./data present: got %q, want %q", d, "data")
		}
	})

	t.Run("empty local data does not shadow installed", func(t *testing.T) {
		work := t.TempDir()
		if err := os.Mkdir(filepath.Join(work, "data"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Chdir(work)
		if d := resolveDataDir("data", false); d != installedDataDir {
			t.Fatalf("empty ./data: got %q, want installed %q", d, installedDataDir)
		}
	})

	t.Run("installed location fallback", func(t *testing.T) {
		t.Chdir(t.TempDir()) // no ./data here
		if d := resolveDataDir("data", false); d != installedDataDir {
			t.Fatalf("no ./data: got %q, want %q", d, installedDataDir)
		}
	})

	t.Run("nothing exists", func(t *testing.T) {
		installedDataDir = filepath.Join(t.TempDir(), "missing")
		t.Chdir(t.TempDir()) // no ./data here either
		if d := resolveDataDir("data", false); d != "data" {
			t.Fatalf("nothing exists: got %q, want %q", d, "data")
		}
	})
}

func TestParseMenuChoicePersianDigits(t *testing.T) {
	// Persian digits type the same as Latin ones (the prompt is Persian).
	if n, ok := parseMenuChoice("۳", 7); !ok || n != 3 {
		t.Fatalf("parseMenuChoice(\"۳\") = %d, %v, want 3, true", n, ok)
	}
	if n, ok := parseMenuInt("۵", 200, 0, 10000); !ok || n != 5 {
		t.Fatalf("parseMenuInt(\"۵\") = %d, %v, want 5, true", n, ok)
	}
}
