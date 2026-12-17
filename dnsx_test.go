// dnsx_test.go — tests for dnsx.go (P1-DNS blockpage + TCP/53,
// P2-IPv6 target lists). No UDP is used anywhere in these tests:
// UDP does not work in the sandbox, TCP loopback does.
//
// NOTE (coordinator dependency): TestIPv6LoadIPList calls loadIPList
// from main.go and assumes the PATCHED behaviour (IPv6 accepted). It
// FAILS until the coordinator applies the loadIPList patch in the
// report. The other IPv6 test (TestIPv6TargetListParsing) uses only
// parseIPListLine from dnsx.go and passes with or without the patch.

package main

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBlockpageAnswer(t *testing.T) {
	blockpage := []string{
		"10.10.34.5",   // inside the filter range 10.10.34.0/24
		"10.10.34.0",   // /24 network address (boundary)
		"10.10.34.255", // /24 broadcast address (boundary)
		"10.10.35.200", // inside /23, outside /24
		"10.10.35.255", // /23 far boundary
		"10.0.0.1",     // private 10/8
		"192.168.1.1",  // private 192.168/16
		"172.16.0.9",   // private 172.16/12
		"127.0.0.1",    // loopback
		"169.254.1.2",  // link-local
		"::1",          // IPv6 loopback
		"fe80::1",      // IPv6 link-local
		"fc00::1",      // IPv6 unique-local
		"fd12:3456::1", // IPv6 unique-local (fd00::/8 half of fc00::/7)
	}
	for _, ip := range blockpage {
		if !isBlockpageAnswer([]string{ip}) {
			t.Errorf("isBlockpageAnswer(%q) = false, want true", ip)
		}
	}

	clean := []string{
		"8.8.8.8",
		"1.1.1.1",
		"93.184.216.34", // example.com
		"2001:4860:4860::8888",
		"2606:4700:4700::1111",
	}
	for _, ip := range clean {
		if isBlockpageAnswer([]string{ip}) {
			t.Errorf("isBlockpageAnswer(%q) = true, want false", ip)
		}
	}

	// A blockpage IP anywhere in the list poisons the whole answer.
	if !isBlockpageAnswer([]string{"93.184.216.34", "10.10.34.5"}) {
		t.Error("isBlockpageAnswer(mixed clean + blockpage) = false, want true")
	}
	// Garbage / empty answers are not blockpages.
	if isBlockpageAnswer([]string{"not-an-ip", ""}) {
		t.Error("isBlockpageAnswer(garbage) = true, want false")
	}
	if isBlockpageAnswer(nil) {
		t.Error("isBlockpageAnswer(nil) = true, want false")
	}
}

// TestFilterPageRanges checks the /24 vs /23 boundary directly on the
// CIDR nets: 10/8 makes every 10.x address a blockpage anyway, so the
// boundary only shows up at the net level.
func TestFilterPageRanges(t *testing.T) {
	if len(filterPageNets) != 2 {
		t.Fatalf("len(filterPageNets) = %d, want 2 (10.10.34.0/24 and /23)", len(filterPageNets))
	}
	// /24: 10.10.34.0–10.10.34.255 only.
	if !filterPageNets[0].Contains(net.ParseIP("10.10.34.255")) {
		t.Error("/24 does not contain 10.10.34.255")
	}
	if filterPageNets[0].Contains(net.ParseIP("10.10.35.0")) {
		t.Error("/24 contains 10.10.35.0, want it outside")
	}
	// /23: 10.10.34.0–10.10.35.255.
	if !filterPageNets[1].Contains(net.ParseIP("10.10.35.255")) {
		t.Error("/23 does not contain 10.10.35.255")
	}
	if filterPageNets[1].Contains(net.ParseIP("10.10.36.0")) {
		t.Error("/23 contains 10.10.36.0, want it outside")
	}
}

func TestBlockpageVerdict(t *testing.T) {
	rep := dnsReply{rcode: 0, answers: 1, a: []string{"10.10.34.5"}}
	verdict, open := blockpageVerdict(rep, controlSet{})
	if verdict != "blockpage" || !open {
		t.Errorf("blockpageVerdict(blockpage reply) = (%q, %v), want (\"blockpage\", true)", verdict, open)
	}
	rep = dnsReply{rcode: 0, answers: 1, a: []string{"93.184.216.34"}}
	verdict, open = blockpageVerdict(rep, controlSet{})
	if verdict != "" || open {
		t.Errorf("blockpageVerdict(clean reply) = (%q, %v), want (\"\", false)", verdict, open)
	}
	// AAAA answers count too.
	rep = dnsReply{rcode: 0, answers: 1, aaaa: []string{"::1"}}
	verdict, open = blockpageVerdict(rep, controlSet{})
	if verdict != "blockpage" || !open {
		t.Errorf("blockpageVerdict(AAAA ::1) = (%q, %v), want (\"blockpage\", true)", verdict, open)
	}
}

func TestIsPrivateAnswer(t *testing.T) {
	// Label only: the verdict stays "hijacked" — this helper only
	// decides whether Detail gets the "private-answer" tag.
	for _, ip := range []string{"10.0.0.1", "192.168.1.1", "172.16.0.5", "127.0.0.1", "0.0.0.0", "100.64.0.1", "169.254.1.2"} {
		if !isPrivateAnswer([]string{ip}) {
			t.Errorf("isPrivateAnswer(%q) = false, want true", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "93.184.216.34"} {
		if isPrivateAnswer([]string{ip}) {
			t.Errorf("isPrivateAnswer(%q) = true, want false", ip)
		}
	}
	if isPrivateAnswer(nil) || isPrivateAnswer([]string{"not-an-ip", ""}) {
		t.Error("isPrivateAnswer(nil/garbage) = true, want false")
	}
	// Mixed: one private answer is enough for the label.
	if !isPrivateAnswer([]string{"93.184.216.34", "10.0.0.1"}) {
		t.Error("isPrivateAnswer(mixed clean + private) = false, want true")
	}
}

func TestCheckTCP53(t *testing.T) {
	// Open: a real loopback TCP listener. checkTCP53Port is used with
	// the listener's ephemeral port — checkTCP53 itself always dials
	// 53 and cannot be pointed at a test listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()
	addr := ln.Addr().(*net.TCPAddr)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if !checkTCP53Port("127.0.0.1", addr.Port, 2*time.Second) {
		t.Errorf("checkTCP53Port(127.0.0.1, open port %d) = false, want true", addr.Port)
	}

	// Closed: a port that was listening a moment ago and is now shut,
	// so nothing answers there.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback (closed case): %v", err)
	}
	closedPort := ln2.Addr().(*net.TCPAddr).Port
	ln2.Close()
	if checkTCP53Port("127.0.0.1", closedPort, 2*time.Second) {
		t.Errorf("checkTCP53Port(127.0.0.1, closed port %d) = true, want false", closedPort)
	}
}

// The 8 well-known IPv6 targets from data/ipv6-targets.txt.
var wantIPv6Targets = []string{
	"2606:4700:4700::1111",
	"2606:4700:4700::1001",
	"2001:4860:4860::8888",
	"2001:4860:4860::8844",
	"2620:fe::fe",
	"2620:fe::9",
	"2620:0:ccc::2",
	"2620:0:ccd::2",
}

func TestIPv6TargetListParsing(t *testing.T) {
	data, err := os.ReadFile("data/ipv6-targets.txt")
	if err != nil {
		t.Fatalf("read data/ipv6-targets.txt: %v", err)
	}
	var got []string
	for _, line := range strings.Split(string(data), "\n") {
		if ip, ok := parseIPListLine(line); ok {
			got = append(got, ip)
		}
	}
	if len(got) != len(wantIPv6Targets) {
		t.Fatalf("parsed %d IPv6 targets, want %d: %v", len(got), len(wantIPv6Targets), got)
	}
	for i, want := range wantIPv6Targets {
		if got[i] != want {
			t.Errorf("target[%d] = %q, want %q", i, got[i], want)
		}
		if net.ParseIP(got[i]).To4() != nil {
			t.Errorf("target[%d] = %q parsed as IPv4, want IPv6", i, got[i])
		}
	}

	// parseIPListLine still handles the IPv4 / comment / bad cases
	// loadIPList has always handled.
	cases := []struct {
		line string
		want string
		ok   bool
	}{
		{"8.8.8.8", "8.8.8.8", true},
		{"1.1.1.1  # comment", "1.1.1.1", true},
		{"2606:4700:4700::1111  # Cloudflare", "2606:4700:4700::1111", true},
		{"", "", false},
		{"# comment", "", false},
		{"not-an-ip", "", false},
		{"999.999.999.999", "", false},
	}
	for _, c := range cases {
		got, ok := parseIPListLine(c.line)
		if ok != c.ok || got != c.want {
			t.Errorf("parseIPListLine(%q) = (%q, %v), want (%q, %v)", c.line, got, ok, c.want, c.ok)
		}
	}

	// Dedup behaviour of the list loader shape: the same address twice
	// parses to the same normalised string.
	a, _ := parseIPListLine("2606:4700:4700::1111")
	b, _ := parseIPListLine("2606:4700:4700:0:0:0:0:1111")
	if a != b {
		t.Errorf("expanded vs compressed form differ: %q vs %q", a, b)
	}
}

// TestIPv6LoadIPList REQUIRES the coordinator's loadIPList patch
// (drop `ip.To4() == nil` from main.go). It FAILS on unpatched main.go:
// the unpatched loader counts all 8 IPv6 lines as bad. Run it after
// the patch; it must then return all 8 targets with bad == 0.
func TestIPv6LoadIPList(t *testing.T) {
	ips, bad, err := loadIPList("data/ipv6-targets.txt")
	if err != nil {
		t.Fatalf("loadIPList(data/ipv6-targets.txt): %v", err)
	}
	if bad != 0 {
		t.Errorf("loadIPList bad = %d, want 0 (IPv6 lines must not be rejected)", bad)
	}
	if len(ips) != len(wantIPv6Targets) {
		t.Fatalf("loadIPList returned %d IPs, want %d: %v", len(ips), len(wantIPv6Targets), ips)
	}
	for i, want := range wantIPv6Targets {
		if ips[i] != want {
			t.Errorf("ips[%d] = %q, want %q", i, ips[i], want)
		}
	}
}
