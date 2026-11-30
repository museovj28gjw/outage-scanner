package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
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
	if len(ips) != 3 || ips[0] != "10.0.0.1" || ips[2] != "10.0.1.1" {
		t.Fatalf("ips = %v, want 3 starting at 10.0.0.1", ips)
	}
}

func TestLoadRecheckJSON(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "results.json")
	data := `[{"ip":"8.8.8.8","port":443,"open":true,"latency_ms":5,"mode":"tcp","detail":""},` +
		`{"ip":"8.8.8.8","port":443,"open":true,"latency_ms":5,"mode":"tcp","detail":""},` +
		`{"ip":"1.1.1.1","port":53,"open":true,"latency_ms":5,"mode":"dns","detail":""}]`
	if err := os.WriteFile(p, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	jobs, err := loadRecheck(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 2 { // duplicate 8.8.8.8:443 must collapse to one
		t.Fatalf("jobs = %d, want 2 (deduplicated)", len(jobs))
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

func TestQUICInitial(t *testing.T) {
	pkt := buildQUICInitial("www.google.com")
	if len(pkt) < 1200 {
		t.Fatalf("QUIC Initial is %d bytes, want >= 1200", len(pkt))
	}
	if pkt[0] != 0xC0 {
		t.Fatalf("first byte = %02x, want 0xC0 (long header, Initial)", pkt[0])
	}
	if binary.BigEndian.Uint32(pkt[1:5]) != 1 {
		t.Fatalf("version = %d, want 1", binary.BigEndian.Uint32(pkt[1:5]))
	}
	// DCID length byte at offset 5 must be 8.
	if pkt[5] != 8 {
		t.Fatalf("DCID length = %d, want 8", pkt[5])
	}
	// The SNI must appear inside the ClientHello payload.
	if !containsBytes(pkt, []byte("www.google.com")) {
		t.Fatal("SNI not found in QUIC Initial payload")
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

func TestSubdomainCandidates(t *testing.T) {
	hosts := subdomainCandidates("example.com", []string{"www", "api", "", "# comment"})
	if len(hosts) != 2 || hosts[0] != "www.example.com" || hosts[1] != "api.example.com" {
		t.Fatalf("hosts = %v, want [www.example.com api.example.com]", hosts)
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
