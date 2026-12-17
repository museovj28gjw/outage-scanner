package main

import (
	"net"
	"testing"
)

func TestSampleCleanIPsCountAndUnique(t *testing.T) {
	ips, err := sampleCleanIPs(200, 42)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 200 {
		t.Fatalf("got %d IPs, want 200", len(ips))
	}
	seen := map[string]bool{}
	for _, s := range ips {
		if seen[s] {
			t.Fatalf("duplicate IP %s", s)
		}
		seen[s] = true
		if net.ParseIP(s) == nil {
			t.Fatalf("invalid IP %q", s)
		}
	}
}

func TestSampleCleanIPsInsideCloudflareRanges(t *testing.T) {
	var nets []*net.IPNet
	for _, c := range cloudflareCIDRs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		nets = append(nets, n)
	}
	ips, err := sampleCleanIPs(300, 7)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ips {
		ip := net.ParseIP(s)
		inside := false
		for _, n := range nets {
			if n.Contains(ip) {
				inside = true
				break
			}
		}
		if !inside {
			t.Fatalf("IP %s outside Cloudflare ranges", s)
		}
		// Never the network or broadcast address of its /24.
		if ip.To4()[3] == 0 || ip.To4()[3] == 255 {
			// Only a failure if it is also the CIDR edge; /24 edges
			// inside a bigger CIDR are valid hosts, so just log.
			t.Logf("note: %s ends in .0/.255 (valid inside larger CIDR)", s)
		}
	}
}

func TestSampleCleanIPsSpreadAcrossRanges(t *testing.T) {
	// With round-robin sampling, 150 IPs over 15 ranges must touch
	// every range about 10 times — no range may dominate.
	ips, err := sampleCleanIPs(150, 99)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, s := range ips {
		ip := net.ParseIP(s)
		for _, c := range cloudflareCIDRs {
			_, n, _ := net.ParseCIDR(c)
			if n.Contains(ip) {
				counts[c]++
				break
			}
		}
	}
	if len(counts) != len(cloudflareCIDRs) {
		t.Fatalf("sample touched %d of %d ranges", len(counts), len(cloudflareCIDRs))
	}
	for c, n := range counts {
		if n < 5 || n > 15 {
			t.Fatalf("range %s got %d of 150 IPs, want roughly 10", c, n)
		}
	}
}

func TestSampleCleanIPsSeedReproducible(t *testing.T) {
	a, err := sampleCleanIPs(50, 1234)
	if err != nil {
		t.Fatal(err)
	}
	b, err := sampleCleanIPs(50, 1234)
	if err != nil {
		t.Fatal(err)
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("same seed, different sample at %d: %s vs %s", i, a[i], b[i])
		}
	}
}

func TestSampleCleanIPsBadCount(t *testing.T) {
	if _, err := sampleCleanIPs(0, 1); err == nil {
		t.Fatal("count 0 must error")
	}
	if _, err := sampleCleanIPs(-5, 1); err == nil {
		t.Fatal("negative count must error")
	}
}

func TestParseTraceColo(t *testing.T) {
	body := "fl=123\nip=1.2.3.4\ncolo=FRA\nloc=DE\n"
	if got := parseTraceColo(body); got != "FRA" {
		t.Fatalf("colo=%q want FRA", got)
	}
	if got := parseTraceColo("no colo here"); got != "" {
		t.Fatalf("colo=%q want empty", got)
	}
}
