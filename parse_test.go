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
