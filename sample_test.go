package main

import (
	mrand "math/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTemp(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHostPickerNoRepeatAndExhausts(t *testing.T) {
	p, err := newHostPicker("10.0.0.0/29") // 6 usable: .1-.6
	if err != nil {
		t.Fatal(err)
	}
	rng := newTestRand(1)
	seen := map[string]bool{}
	for i := 0; i < 6; i++ {
		ip, ok := p.next(rng)
		if !ok {
			t.Fatalf("ran out after %d picks, want 6", i)
		}
		if seen[ip] {
			t.Fatalf("repeated %s", ip)
		}
		seen[ip] = true
		if ip == "10.0.0.0" || ip == "10.0.0.7" {
			t.Fatalf("picked network/broadcast %s", ip)
		}
	}
	if _, ok := p.next(rng); ok {
		t.Fatal("picker must be empty after all hosts are used")
	}
}

func TestHostPickerSingleAndPair(t *testing.T) {
	p, _ := newHostPicker("8.8.8.8/32")
	if ip, ok := p.next(newTestRand(1)); !ok || ip != "8.8.8.8" {
		t.Fatalf("/32 gave %q %v", ip, ok)
	}
	if _, ok := p.next(newTestRand(1)); ok {
		t.Fatal("/32 has only one host")
	}
	q, _ := newHostPicker("1.2.3.4/31")
	n := 0
	for {
		if _, ok := q.next(newTestRand(2)); !ok {
			break
		}
		n++
	}
	if n != 2 {
		t.Fatalf("/31 gave %d hosts, want 2", n)
	}
}

// Random mode must reach the MIDDLE of a range; edge mode never does.
func TestSampleRangesRandomIsNotEdgeOnly(t *testing.T) {
	p := writeTemp(t, "r.txt", "20.0.0.0/24\n")
	ips, err := sampleRangesSeed(p, 40, true, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 40 {
		t.Fatalf("got %d IPs, want 40", len(ips))
	}
	middle := 0
	seen := map[string]bool{}
	for _, s := range ips {
		if seen[s] {
			t.Fatalf("duplicate %s", s)
		}
		seen[s] = true
		last := int(net.ParseIP(s).To4()[3])
		if last > 30 && last < 225 {
			middle++
		}
	}
	if middle < 10 {
		t.Fatalf("only %d of 40 IPs from the middle of the /24 — still edge-biased: %v", middle, ips)
	}
	edge, err := sampleRangesSeed(p, 4, false, 7)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(edge, ",") != "20.0.0.1,20.0.0.254,20.0.0.2,20.0.0.253" {
		t.Fatalf("edge mode changed: %v", edge)
	}
}

func TestSampleRangesSeedReproducible(t *testing.T) {
	p := writeTemp(t, "r.txt", "20.0.0.0/24\n30.0.0.0/22\n40.0.0.0/30\n")
	a, _ := sampleRangesSeed(p, 50, true, 99)
	b, _ := sampleRangesSeed(p, 50, true, 99)
	c, _ := sampleRangesSeed(p, 50, true, 100)
	if strings.Join(a, ",") != strings.Join(b, ",") {
		t.Fatal("same seed must give the same sample")
	}
	if strings.Join(a, ",") == strings.Join(c, ",") {
		t.Fatal("different seeds should differ")
	}
}

// Few ranges + large max used to be quadratic (one IP per round,
// re-walking the range each time). It must finish fast and fill up.
func TestSampleRangesBigMaxIsFast(t *testing.T) {
	p := writeTemp(t, "r.txt", "50.0.0.0/8\n60.0.0.0/30\n")
	for _, shuffle := range []bool{false, true} {
		start := time.Now()
		ips, err := sampleRangesSeed(p, 200000, shuffle, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(ips) != 200000 {
			t.Fatalf("shuffle=%v: got %d IPs, want 200000", shuffle, len(ips))
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("shuffle=%v took %v", shuffle, d)
		}
	}
}

func TestSampleRangesSmallRangeExhausts(t *testing.T) {
	p := writeTemp(t, "r.txt", "10.0.0.0/30\n10.0.1.0/30\n") // 2 usable each
	ips, err := sampleRangesSeed(p, 100, true, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 4 {
		t.Fatalf("got %v, want exactly the 4 usable hosts", ips)
	}
}

const foreignFixture = `# header
# --- Big (8 CIDRs; test) ---
11.0.0.0/24
11.0.1.0/24
11.0.2.0/24
11.0.3.0/24
11.0.4.0/24
11.0.5.0/24
11.0.6.0/24
11.0.7.0/24

# --- Small (1 CIDRs; test) ---
12.0.0.0/24

# --- Tiny (1 CIDRs; test) ---
13.0.0.5/32

# --- Private (1 CIDRs; must never be sampled) ---
10.9.0.0/24
`

// The big provider must not drown the small ones, every IP names its
// provider, and a /32 provider gives its single IP once.
func TestSampleForeignFairAndAttributed(t *testing.T) {
	p := writeTemp(t, "foreign.txt", foreignFixture)
	ips, prov, err := sampleForeignRangesSeed(p, 30, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 30 {
		t.Fatalf("got %d IPs, want 30", len(ips))
	}
	count := map[string]int{}
	seen := map[string]bool{}
	for _, ip := range ips {
		if seen[ip] {
			t.Fatalf("duplicate %s", ip)
		}
		seen[ip] = true
		name := prov[ip]
		if name == "" {
			t.Fatalf("%s has no provider", ip)
		}
		count[name]++
		if strings.HasPrefix(ip, "10.") {
			t.Fatalf("private IP %s was sampled", ip)
		}
	}
	if count["Tiny"] != 1 {
		t.Fatalf("Tiny gave %d IPs, want exactly 1", count["Tiny"])
	}
	if count["Private"] != 0 {
		t.Fatalf("Private gave %d IPs, want 0", count["Private"])
	}
	// 30 IPs, Tiny=1, so Big and Small split the other 29 evenly (±1):
	// the 8-CIDR provider gets no more than the 1-CIDR provider.
	if d := count["Big"] - count["Small"]; d < -1 || d > 1 {
		t.Fatalf("unfair split: %v", count)
	}
}

// Every one of the Big provider's CIDRs is reachable, not just the first
// ones in file order.
func TestSampleForeignCoversAllCIDRsOfAProvider(t *testing.T) {
	p := writeTemp(t, "foreign.txt", foreignFixture)
	hit := map[string]bool{}
	for seed := int64(1); seed <= 40; seed++ {
		ips, prov, err := sampleForeignRangesSeed(p, 6, seed)
		if err != nil {
			t.Fatal(err)
		}
		for _, ip := range ips {
			if prov[ip] == "Big" {
				hit[strings.Join(strings.Split(ip, ".")[:3], ".")] = true
			}
		}
	}
	if len(hit) != 8 {
		t.Fatalf("only %d of 8 Big CIDRs ever sampled: %v", len(hit), hit)
	}
}

func TestSampleForeignAskMoreThanExists(t *testing.T) {
	p := writeTemp(t, "foreign.txt", "# --- A (1 CIDRs; t) ---\n9.9.9.0/30\n# --- B (1 CIDRs; t) ---\n8.8.8.8/32\n")
	ips, _, err := sampleForeignRangesSeed(p, 1000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 3 { // 2 usable in /30 + 1
		t.Fatalf("got %v, want 3 IPs total", ips)
	}
}

func TestSampleForeignNoSectionsIsError(t *testing.T) {
	p := writeTemp(t, "plain.txt", "1.2.3.0/24\n")
	if _, _, err := sampleForeignRanges(p, 10); err == nil {
		t.Fatal("a file without provider sections must be an error")
	}
	if fileHasProviderSections(p) {
		t.Fatal("plain file wrongly detected as sectioned")
	}
}

// The real data file: fair across all providers, skip lists respected.
func TestSampleForeignRealData(t *testing.T) {
	ips, prov, err := sampleForeignRangesSeed(filepath.Join("data", "foreign-ranges.txt"), 3000, 11)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 3000 {
		t.Fatalf("got %d, want 3000", len(ips))
	}
	secs, _ := loadForeignSections(filepath.Join("data", "foreign-ranges.txt"))
	names := map[string]bool{}
	for _, ip := range ips {
		names[prov[ip]] = true
	}
	if len(names) != len(secs) {
		t.Fatalf("sample touched %d of %d providers", len(names), len(secs))
	}
	skip := builtinSkipNets()
	for _, ip := range ips {
		if inAnyNet(ip, skip) {
			t.Fatalf("reserved IP %s sampled", ip)
		}
	}
}

func TestForeignRangesAgeNote(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	fresh := writeTemp(t, "a.txt", "# Generated: 2026-12-01\n# --- A (1 CIDRs; t) ---\n1.1.1.0/24\n")
	old := writeTemp(t, "b.txt", "# Generated: 2026-06-01\n# --- A (1 CIDRs; t) ---\n1.1.1.0/24\n")
	none := writeTemp(t, "c.txt", "# --- A (1 CIDRs; t) ---\n1.1.1.0/24\n")
	if n := foreignRangesAgeNote(fresh, now); n != "" {
		t.Fatalf("fresh file got a warning: %q", n)
	}
	if n := foreignRangesAgeNote(old, now); !strings.Contains(n, "روز") {
		t.Fatalf("old file must warn, got %q", n)
	}
	if n := foreignRangesAgeNote(none, now); n == "" {
		t.Fatal("undated file must get a note")
	}
}

func newTestRand(seed int64) *mrand.Rand { return mrand.New(mrand.NewSource(seed)) }

func TestSectionName(t *testing.T) {
	cases := map[string]string{
		"Google services (132 CIDRs; goog.json) ---":                                        "Google services",
		"Akamai (origin ACL supernets, not edges) (6 CIDRs; akamai_ipv4_CIDRs.txt) ---":     "Akamai (origin ACL supernets, not edges)",
		"Microsoft / Azure (1255 CIDRs; RIPEstat AS8075) ---":                               "Microsoft / Azure",
		"Netlify known load balancers (4 CIDRs; no public list; known IPs, may change) ---": "Netlify known load balancers",
		"Plain ---": "Plain ---",
	}
	for in, want := range cases {
		if got := sectionName(in); got != want {
			t.Errorf("sectionName(%q) = %q, want %q", in, got, want)
		}
	}
}
