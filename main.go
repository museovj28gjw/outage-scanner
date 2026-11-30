// outage-scanner v3 — a fast, simple network scanner.
// Stdlib only, no external dependencies.
//
// What it does (v1 + v2, unchanged):
//  1. TCP mode (default): try to connect to each IP in a CIDR on given ports.
//  2. DNS mode (-dns google.com): send a DNS query to each IP on port 53 (UDP)
//     and record which IPs answer — those are working DNS resolvers.
//  3. SNI mode (-sni example.com): do a TLS handshake on port 443 with the
//     given SNI, and record which IPs complete it.
//  4. Resolver sweep (-resolvers file): test every IP in a resolver list
//     (data/resolvers.txt) with a DNS query.
//  5. Site mode (-sites file): resolve each domain in data/sites.txt and
//     test TCP 443 + TLS (SNI) on the IPs it resolves to.
//  6. SNI list (-sni-list file): test many SNI names against target IPs.
//  7. Ranges mode (-ranges file): sample IPs from a CIDR list file
//     (data/iran-ranges.txt) — never scans the whole file by default.
//  8. Re-check (-recheck results.json): test only previously-open results.
//  9. Interactive menu: run with NO flags and answer the questions.
//
// v3 additions (ideas borrowed from PYDNS-Scanner, BugScanX, mr-scanner,
// OONI / Censored Planet methodology — see README "v3" section):
//  10. Deep resolver verdicts: each resolver is compared against trusted
//     control resolvers (8.8.8.8, 1.1.1.1) — clean / hijacked / filtered /
//     refused / timeout — plus a random-subdomain wildcard-hijack probe,
//     A + AAAA queries, DNSSEC (AD bit) and EDNS flags.
//  11. DoT (-dot, port 853, real query over TLS) and DoH (-doh, port 443)
//     probes, opt-in on sweeps.
//  12. QUIC probe (-quic): UDP/443 QUIC Initial, any reply counts.
//  13. Subdomain bug-host scan (-subdomains domain): common prefixes from
//     data/subdomains.txt, resolved + TLS/SNI-tested — SNI candidates.
//  14. Reverse IP (-reverse): which sites.txt domains share one IP.
//  15. SAN-aware SNI verdicts (match / wildcard / mismatch).
//  16. Bidirectional range sampling: samples come from both ends of each
//     CIDR, so a small sample still covers the range.
//
// Two views matter, and the menu asks which one you are in:
//   - A server INSIDE Iran sees the OUTBOUND view: which foreign sites,
//     resolvers and SNIs are still reachable FROM Iran.
//   - A server ABROAD sees the INBOUND view: which Iran IPs answer the
//     outside on 443/53/80, and which SNIs Iran IPs accept.
//
// WARNING: only scan IP ranges you own or are allowed to test.
// Scanning the whole internet or other people's networks without
// permission is not allowed and can get you blocked or in trouble.
package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Result is one scan result (one IP + one port, or one IP in DNS/SNI mode).
type Result struct {
	IP        string   `json:"ip"`
	Port      int      `json:"port"`
	Open      bool     `json:"open"`
	LatencyMs int64    `json:"latency_ms"`
	Mode      string   `json:"mode"`              // "tcp", "dns", "sni" or "site"
	Detail    string   `json:"detail"`            // e.g. DNS answer count, TLS certificate name
	Verdict   string   `json:"verdict,omitempty"` // v3: clean / hijacked / filtered / refused / timeout / ...
	Answers   []string `json:"answers,omitempty"` // v3: DNS answer IPs (A + AAAA)
	DNSSEC    bool     `json:"dnssec,omitempty"`  // v3: AD bit seen in the reply
	EDNS      bool     `json:"edns,omitempty"`    // v3: OPT record seen in the reply
}

// job is one single check: an IP + port, plus the SNI/domain it needs.
type job struct {
	ip     string
	port   int
	sni    string // for SNI mode
	domain string // for DNS mode
}

// checker runs one job and returns its Result.
type checker func(j job) Result

// scanConfig holds the knobs shared by the CLI and the menu.
type scanConfig struct {
	workers int
	timeout time.Duration
	rate    int    // max checks per second, 0 = unlimited
	out     string // output file prefix, e.g. "results"
	csvOut  bool
	yes     bool // skip big-scan confirmations
	dataDir string
}

func main() {
	// --- command-line flags (v1 flags unchanged) ---
	cidrFlag := flag.String("cidr", "8.8.8.8/32", "CIDR range to scan, e.g. 1.2.3.0/24")
	portsFlag := flag.String("ports", "443,53,80", "comma-separated ports to try in TCP mode")
	workersFlag := flag.Int("workers", 100, "how many IPs to test at the same time")
	timeoutFlag := flag.Duration("timeout", 2*time.Second, "timeout per connection, e.g. 2s")
	dnsFlag := flag.String("dns", "", "DNS mode: domain to ask each resolver, e.g. google.com")
	sniFlag := flag.String("sni", "", "SNI mode: SNI name for TLS handshake on port 443, e.g. example.com")
	// --- v2 flags ---
	listFlag := flag.String("list", "", "IP list file (one IP per line) to scan instead of -cidr")
	rangesFlag := flag.String("ranges", "", "CIDR list file to sample from, e.g. data/iran-ranges.txt")
	maxIPsFlag := flag.Int("max-ips", 1000, "max IPs to take from -ranges (never the whole file by default)")
	resolversFlag := flag.String("resolvers", "", "resolver sweep: file with one resolver IP per line, e.g. data/resolvers.txt")
	sitesFlag := flag.String("sites", "", "site mode: file with one domain per line, e.g. data/sites.txt")
	sniListFlag := flag.String("sni-list", "", "SNI mode with many names: file with one SNI per line, e.g. data/sni-candidates.txt")
	recheckFlag := flag.String("recheck", "", "re-check only previously-open results from a results.json (or .txt) file")
	rateFlag := flag.Int("rate", 0, "max checks per second (0 = unlimited). Use it to avoid hammering a network.")
	outFlag := flag.String("out", "results", "output file prefix: <prefix>.txt and <prefix>.json (and .csv with -csv)")
	csvFlag := flag.Bool("csv", false, "also write <prefix>.csv")
	yesFlag := flag.Bool("yes", false, "skip the confirmation for very large scans")
	dataFlag := flag.String("data", "data", "directory with the data files (iran-ranges.txt, resolvers.txt, sites.txt, ...)")
	shuffleFlag := flag.Bool("shuffle", false, "shuffle sampled IPs from -ranges instead of taking them in order")
	// --- v3 flags ---
	qtypesFlag := flag.String("qtypes", "A,AAAA", "DNS record types for deep checks, e.g. A,AAAA,TXT")
	controlFlag := flag.String("control", "8.8.8.8,1.1.1.1", "trusted control resolvers for hijack comparison")
	dotFlag := flag.Bool("dot", false, "also test DNS-over-TLS on port 853 (sweeps and -list)")
	dohFlag := flag.Bool("doh", false, "also test DNS-over-HTTPS on port 443 (sweeps and -list)")
	quicFlag := flag.Bool("quic", false, "QUIC probe: send a QUIC Initial to UDP/443 instead of TCP")
	subdomainsFlag := flag.String("subdomains", "", "subdomain bug-host scan for a base domain, e.g. example.com")
	subdomainsFileFlag := flag.String("subdomains-file", "", "prefix list for -subdomains (default data/subdomains.txt)")
	reverseFlag := flag.Bool("reverse", false, "reverse IP: group -sites domains by resolved IP")
	flag.Parse()

	// Which flags did the user actually set? If none, show the menu.
	setFlags := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	if len(setFlags) == 0 {
		runMenu(*dataFlag)
		return
	}

	cfg := scanConfig{
		workers: *workersFlag,
		timeout: *timeoutFlag,
		rate:    *rateFlag,
		out:     *outFlag,
		csvOut:  *csvFlag,
		yes:     *yesFlag,
		dataDir: *dataFlag,
	}

	// --- site mode ---
	if *sitesFlag != "" && !*reverseFlag { // -reverse takes the -sites file instead
		domains, err := loadDomains(*sitesFlag)
		if err != nil {
			fatalf("cannot read sites file %q: %v", *sitesFlag, err)
		}
		fmt.Printf("mode=site file=%s domains=%d workers=%d timeout=%s\n", *sitesFlag, len(domains), cfg.workers, cfg.timeout)
		open, total := runSiteScan(domains, cfg)
		finish(open, total, cfg)
		return
	}

	// --- reverse IP mode: which domains share one IP? ---
	if *reverseFlag {
		if *sitesFlag == "" {
			fatalf("-reverse needs -sites <file> (domains to group by IP)")
		}
		domains, err := loadDomains(*sitesFlag)
		if err != nil {
			fatalf("cannot read sites file %q: %v", *sitesFlag, err)
		}
		fmt.Printf("mode=reverse file=%s domains=%d timeout=%s\n", *sitesFlag, len(domains), cfg.timeout)
		runReverse(domains, cfg)
		return
	}

	// --- subdomain bug-host scan ---
	if *subdomainsFlag != "" {
		prefixFile := *subdomainsFileFlag
		if prefixFile == "" {
			prefixFile = dataPath(cfg.dataDir, "subdomains.txt")
		}
		prefixes, err := loadPrefixes(prefixFile)
		if err != nil {
			fatalf("cannot read prefixes file %q: %v", prefixFile, err)
		}
		fmt.Printf("mode=subdomains domain=%s prefixes=%d workers=%d timeout=%s\n", *subdomainsFlag, len(prefixes), cfg.workers, cfg.timeout)
		open, total := runSubdomainScan(*subdomainsFlag, prefixes, cfg)
		finish(open, total, cfg)
		return
	}

	// --- re-check mode: targets come from a previous results file ---
	if *recheckFlag != "" {
		jobs, err := loadRecheck(*recheckFlag)
		if err != nil {
			fatalf("cannot read recheck file %q: %v", *recheckFlag, err)
		}
		mode, check := pickChecker(*dnsFlag, *sniFlag, cfg.timeout)
		fmt.Printf("mode=recheck+%s file=%s targets=%d workers=%d timeout=%s\n", mode, *recheckFlag, len(jobs), cfg.workers, cfg.timeout)
		open, total := runJobs(jobs, cfg, check)
		finish(open, total, cfg)
		return
	}

	// --- resolver sweep mode (v3: deep verdicts against the control) ---
	if *resolversFlag != "" {
		domain := *dnsFlag
		if domain == "" {
			// example.com has ONE stable A answer worldwide, so a
			// mismatch against the control really means hijack.
			// google.com answers vary by location and would cause
			// false "hijacked" verdicts.
			domain = "example.com"
		}
		qtypes, err := parseQtypes(*qtypesFlag)
		if err != nil {
			fatalf("bad -qtypes: %v", err)
		}
		controls := strings.Split(*controlFlag, ",")
		control := resolveControl(domain, controls, cfg.timeout)
		if !control.ok {
			fmt.Printf("warning: control resolvers %v did not answer — verdicts will be 'open-unverified'\n", controls)
		}
		ips, bad, err := loadIPList(*resolversFlag)
		if err != nil {
			fatalf("cannot read resolvers file %q: %v", *resolversFlag, err)
		}
		if bad > 0 {
			fmt.Printf("warning: skipped %d invalid lines in %s\n", bad, *resolversFlag)
		}
		dc := deepDNSConfig{domain: domain, qtypes: qtypes, controls: controls, timeout: cfg.timeout}
		jobs := make([]job, 0, len(ips))
		for _, ip := range ips {
			jobs = append(jobs, job{ip: ip, port: 53, domain: domain})
		}
		fmt.Printf("mode=dns-sweep file=%s resolvers=%d domain=%s qtypes=%s workers=%d timeout=%s rate=%d/s dot=%v doh=%v\n",
			*resolversFlag, len(jobs), domain, *qtypesFlag, cfg.workers, cfg.timeout, cfg.rate, *dotFlag, *dohFlag)
		guardSize(len(jobs), cfg)
		open, all := runJobsCollect(jobs, cfg, dnsDeepChecker(dc, control))
		printVerdicts(all)
		printFastest(open, 10)
		total := len(jobs)
		// Optional DoT / DoH on the same IPs.
		if *dotFlag {
			fmt.Println("--- DoT (853) ---")
			dotJobs := make([]job, 0, len(ips))
			for _, ip := range ips {
				dotJobs = append(dotJobs, job{ip: ip, port: 853, domain: domain})
			}
			dotCheck := func(j job) Result { return checkDoT(j.ip, domain, qtypes, control, cfg.timeout) }
			o2, a2 := runJobsCollect(dotJobs, cfg, dotCheck)
			printVerdicts(a2)
			open = append(open, o2...)
			total += len(dotJobs)
		}
		if *dohFlag {
			fmt.Println("--- DoH (443) ---")
			dohJobs := make([]job, 0, len(ips))
			for _, ip := range ips {
				dohJobs = append(dohJobs, job{ip: ip, port: 443, domain: domain})
			}
			dohCheck := func(j job) Result { return checkDoH(j.ip, domain, qtypes, control, cfg.timeout) }
			o2, a2 := runJobsCollect(dohJobs, cfg, dohCheck)
			printVerdicts(a2)
			open = append(open, o2...)
			total += len(dohJobs)
		}
		finish(open, total, cfg)
		return
	}

	// --- DoT / DoH standalone on a list file ---
	if *dotFlag || *dohFlag {
		if *listFlag == "" {
			fatalf("-dot / -doh need -list <file> (or use -resolvers for a sweep)")
		}
		domain := *dnsFlag
		if domain == "" {
			domain = "example.com"
		}
		qtypes, err := parseQtypes(*qtypesFlag)
		if err != nil {
			fatalf("bad -qtypes: %v", err)
		}
		controls := strings.Split(*controlFlag, ",")
		control := resolveControl(domain, controls, cfg.timeout)
		ips, bad, err := loadIPList(*listFlag)
		if err != nil {
			fatalf("cannot read list file %q: %v", *listFlag, err)
		}
		if bad > 0 {
			fmt.Printf("warning: skipped %d invalid lines in %s\n", bad, *listFlag)
		}
		var open []Result
		total := 0
		if *dotFlag {
			jobs := make([]job, 0, len(ips))
			for _, ip := range ips {
				jobs = append(jobs, job{ip: ip, port: 853, domain: domain})
			}
			fmt.Printf("mode=dot list=%s ips=%d domain=%s workers=%d timeout=%s\n", *listFlag, len(ips), domain, cfg.workers, cfg.timeout)
			o, a := runJobsCollect(jobs, cfg, func(j job) Result { return checkDoT(j.ip, domain, qtypes, control, cfg.timeout) })
			printVerdicts(a)
			open = append(open, o...)
			total += len(jobs)
		}
		if *dohFlag {
			jobs := make([]job, 0, len(ips))
			for _, ip := range ips {
				jobs = append(jobs, job{ip: ip, port: 443, domain: domain})
			}
			fmt.Printf("mode=doh list=%s ips=%d domain=%s workers=%d timeout=%s\n", *listFlag, len(ips), domain, cfg.workers, cfg.timeout)
			o, a := runJobsCollect(jobs, cfg, func(j job) Result { return checkDoH(j.ip, domain, qtypes, control, cfg.timeout) })
			printVerdicts(a)
			open = append(open, o...)
			total += len(jobs)
		}
		finish(open, total, cfg)
		return
	}

	// --- build the target IP list (CIDR / list file / ranges file) ---
	ports, err := parsePorts(*portsFlag)
	if err != nil {
		fatalf("bad -ports %q: %v", *portsFlag, err)
	}
	var ips []string
	switch {
	case *rangesFlag != "":
		ips, err = sampleRanges(*rangesFlag, *maxIPsFlag, *shuffleFlag)
		if err != nil {
			fatalf("cannot sample ranges file %q: %v", *rangesFlag, err)
		}
		fmt.Printf("ranges=%s sampled=%d (max-ips=%d shuffle=%v)\n", *rangesFlag, len(ips), *maxIPsFlag, *shuffleFlag)
	case *listFlag != "":
		ips, _, err = loadIPList(*listFlag)
		if err != nil {
			fatalf("cannot read list file %q: %v", *listFlag, err)
		}
		fmt.Printf("list=%s ips=%d\n", *listFlag, len(ips))
	default:
		ips, err = expandCIDR(*cidrFlag)
		if err != nil {
			fatalf("bad -cidr %q: %v", *cidrFlag, err)
		}
		if len(ips) > 65536 {
			fatalf("range too big: %d IPs (max 65536). Use a smaller CIDR or -ranges with -max-ips.", len(ips))
		}
		fmt.Printf("cidr=%s ips=%d\n", *cidrFlag, len(ips))
	}
	if len(ips) == 0 {
		fatalf("no target IPs — nothing to scan")
	}

	// --- pick the check: QUIC, SNI list, single SNI, DNS, or plain TCP ---
	var jobs []job
	var mode string
	var check checker
	switch {
	case *quicFlag:
		mode = "quic"
		sni := *sniFlag
		if sni == "" {
			sni = "www.google.com"
		}
		for _, ip := range ips {
			jobs = append(jobs, job{ip: ip, port: 443, sni: sni})
		}
		fmt.Printf("mode=%s sni=%s workers=%d timeout=%s\n", mode, sni, cfg.workers, cfg.timeout)
		check = func(j job) Result { return checkQUIC(j.ip, j.sni, cfg.timeout) }
	case *sniListFlag != "":
		snis, err := loadDomains(*sniListFlag)
		if err != nil {
			fatalf("cannot read SNI list %q: %v", *sniListFlag, err)
		}
		mode = "sni-list"
		for _, ip := range ips {
			for _, sni := range snis {
				jobs = append(jobs, job{ip: ip, port: 443, sni: sni})
			}
		}
		fmt.Printf("mode=%s snis=%d workers=%d timeout=%s\n", mode, len(snis), cfg.workers, cfg.timeout)
		check = sniChecker(cfg.timeout)
	case *sniFlag != "":
		mode = "sni"
		for _, ip := range ips {
			jobs = append(jobs, job{ip: ip, port: 443, sni: *sniFlag})
		}
		fmt.Printf("mode=%s sni=%s workers=%d timeout=%s\n", mode, *sniFlag, cfg.workers, cfg.timeout)
		check = sniChecker(cfg.timeout)
	case *dnsFlag != "":
		mode = "dns"
		for _, ip := range ips {
			jobs = append(jobs, job{ip: ip, port: 53, domain: *dnsFlag})
		}
		fmt.Printf("mode=%s domain=%s workers=%d timeout=%s\n", mode, *dnsFlag, cfg.workers, cfg.timeout)
		check = dnsChecker(cfg.timeout)
	default:
		mode = "tcp"
		for _, ip := range ips {
			for _, p := range ports {
				jobs = append(jobs, job{ip: ip, port: p})
			}
		}
		fmt.Printf("mode=%s ports=%v workers=%d timeout=%s\n", mode, ports, cfg.workers, cfg.timeout)
		check = tcpChecker(cfg.timeout)
	}

	guardSize(len(jobs), cfg)
	open, total := runJobs(jobs, cfg, check)
	finish(open, total, cfg)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

// pickChecker returns the mode name and checker for recheck mode,
// following the -dns / -sni flags (plain TCP otherwise).
func pickChecker(dnsDomain, sni string, timeout time.Duration) (string, checker) {
	if dnsDomain != "" {
		return "dns", dnsChecker(timeout)
	}
	if sni != "" {
		return "sni", sniChecker(timeout)
	}
	return "tcp", tcpChecker(timeout)
}

// guardSize refuses absurdly large scans unless -yes was given.
// A single accidental run should never spray millions of packets.
func guardSize(jobs int, cfg scanConfig) {
	const hardLimit = 500000
	if jobs > hardLimit && !cfg.yes {
		fatalf("scan too big: %d checks (limit %d). Narrow the range, lower -max-ips, or pass -yes if you really mean it.", jobs, hardLimit)
	}
	if jobs > 100000 {
		fmt.Printf("warning: large scan — %d checks. This takes a while and makes a lot of traffic.\n", jobs)
	}
}

// finish prints the summary and saves the open results.
func finish(open []Result, total int, cfg scanConfig) {
	fmt.Printf("\nDone: %d checks, %d open.\n", total, len(open))
	if err := saveText(cfg.out+".txt", open); err != nil {
		fmt.Fprintf(os.Stderr, "cannot write %s: %v\n", cfg.out+".txt", err)
	}
	if err := saveJSON(cfg.out+".json", open); err != nil {
		fmt.Fprintf(os.Stderr, "cannot write %s: %v\n", cfg.out+".json", err)
	}
	fmt.Printf("Saved open results to %s.txt and %s.json\n", cfg.out, cfg.out)
	if cfg.csvOut {
		if err := saveCSV(cfg.out+".csv", open); err != nil {
			fmt.Fprintf(os.Stderr, "cannot write %s: %v\n", cfg.out+".csv", err)
		} else {
			fmt.Printf("Saved open results to %s.csv\n", cfg.out)
		}
	}
}

// ---------------------------------------------------------------------------
// Target lists
// ---------------------------------------------------------------------------

// expandCIDR turns "1.2.3.0/24" into a list of IP strings.
// For normal ranges it skips the network and broadcast address.
func expandCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	ones, bits := ipnet.Mask.Size()
	hostBits := bits - ones
	count := 1 << hostBits // 2^hostBits, e.g. /24 -> 256

	var out []string
	for i := 0; i < count; i++ {
		// Copy the network address and add i to it.
		next := make(net.IP, len(ip))
		copy(next, ip)
		// Add i to the last 4 bytes (IPv4).
		v := binary.BigEndian.Uint32(next.To4()) + uint32(i)
		binary.BigEndian.PutUint32(next.To4(), v)
		// Skip network (.0) and broadcast (.255) for ranges bigger than /31.
		if count > 2 && (i == 0 || i == count-1) {
			continue
		}
		out = append(out, next.String())
	}
	return out, nil
}

// cidrIPs returns at most max usable IPs from a CIDR (skips network and
// broadcast for ranges bigger than /31). It never builds the whole range.
// The IPs come in BIDIRECTIONAL order (PYDNS idea): first from the start,
// then from the end, then start+1, end-1, ... — so a small sample still
// covers both ends of the range instead of only its beginning.
func cidrIPs(cidr string, max int) ([]string, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	ones, bits := ipnet.Mask.Size()
	hostBits := bits - ones
	count := 1 << hostBits
	if count <= 0 {
		return nil, fmt.Errorf("bad CIDR %q", cidr)
	}
	start := binary.BigEndian.Uint32(ipnet.IP.To4())
	skipFirst := 0
	if count > 2 {
		skipFirst = 1 // skip the network address
	}
	usable := count - skipFirst
	if count > 2 {
		usable-- // skip the broadcast address
	}
	if usable < 0 {
		usable = 0
	}
	take := usable
	if take > max {
		take = max
	}
	out := make([]string, 0, take)
	ipStr := func(i int) string {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, start+uint32(skipFirst+i))
		return ip.String()
	}
	lo, hi := 0, usable-1
	for len(out) < take && lo <= hi {
		out = append(out, ipStr(lo))
		if len(out) >= take {
			break
		}
		if hi != lo {
			out = append(out, ipStr(hi))
		}
		lo++
		hi--
	}
	return out, nil
}

// sampleRanges reads a file of CIDRs (one per line, # = comment) and takes
// at most maxIPs addresses from it, in file order unless shuffle is set.
// The full Iran file holds ~10.8 million IPs — this never takes all of it.
func sampleRanges(path string, maxIPs int, shuffle bool) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var cidrs []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, _, err := net.ParseCIDR(line); err != nil {
			return nil, fmt.Errorf("bad CIDR %q in %s", line, path)
		}
		cidrs = append(cidrs, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if maxIPs <= 0 {
		return nil, fmt.Errorf("-max-ips must be positive")
	}
	var out []string
	remaining := maxIPs
	for _, c := range cidrs {
		if remaining <= 0 {
			break
		}
		ips, err := cidrIPs(c, remaining)
		if err != nil {
			return nil, err
		}
		out = append(out, ips...)
		remaining -= len(ips)
	}
	if shuffle {
		mrand.Seed(time.Now().UnixNano())
		mrand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	}
	return out, nil
}

// loadIPList reads one IPv4 address per line (# = comment).
// Returns the valid IPs and how many lines were invalid.
func loadIPList(path string) ([]string, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	var out []string
	bad := 0
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Allow "1.2.3.4  # comment" — take the first field.
		if fields := strings.Fields(line); len(fields) > 0 {
			line = fields[0]
		}
		ip := net.ParseIP(line)
		if ip == nil || ip.To4() == nil {
			bad++
			continue
		}
		s := ip.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, 0, err
	}
	return out, bad, nil
}

// loadDomains reads one domain per line (# = comment), lower-cased.
func loadDomains(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(strings.ToLower(sc.Text()))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if fields := strings.Fields(line); len(fields) > 0 {
			line = fields[0]
		}
		if !strings.Contains(line, ".") {
			continue
		}
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no domains in %s", path)
	}
	return out, nil
}

// loadRecheck reads IPs from a previous results file (results.json or
// results.txt) so only the previously-open hosts are tested again.
// The check itself (TCP/DNS/SNI) comes from the flags given this time.
func loadRecheck(path string) ([]job, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seen := map[string]job{}
	add := func(ip string, port int) {
		if net.ParseIP(ip) == nil || port < 1 || port > 65535 {
			return
		}
		key := ip + ":" + strconv.Itoa(port)
		seen[key] = job{ip: ip, port: port}
	}
	if strings.HasSuffix(path, ".json") {
		var res []Result
		if err := json.Unmarshal(data, &res); err != nil {
			return nil, err
		}
		for _, r := range res {
			add(r.IP, r.Port)
		}
	} else {
		// results.txt lines look like: "8.8.8.8:443 open 15ms [tcp]"
		re := regexp.MustCompile(`^(\d+\.\d+\.\d+\.\d+):(\d+)\s`)
		for _, line := range strings.Split(string(data), "\n") {
			m := re.FindStringSubmatch(strings.TrimSpace(line))
			if m == nil {
				continue
			}
			p, _ := strconv.Atoi(m[2])
			add(m[1], p)
		}
	}
	out := make([]job, 0, len(seen))
	for _, j := range seen {
		out = append(out, j)
	}
	sort.Slice(out, func(i, k int) bool {
		if out[i].ip == out[k].ip {
			return out[i].port < out[k].port
		}
		return out[i].ip < out[k].ip
	})
	if len(out) == 0 {
		return nil, fmt.Errorf("no previous results found in %s", path)
	}
	return out, nil
}

// parsePorts turns "443,53,80" into []int{443, 53, 80}.
func parsePorts(s string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var p int
		if _, err := fmt.Sscanf(part, "%d", &p); err != nil {
			return nil, fmt.Errorf("bad port %q", part)
		}
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port out of range: %d", p)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no ports given")
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// The scan engine
// ---------------------------------------------------------------------------

// runJobs runs every job through the checker with a worker pool,
// an optional rate limit, and progress lines. Returns the open results.
func runJobs(jobs []job, cfg scanConfig, check checker) ([]Result, int) {
	open, _ := runJobsCollect(jobs, cfg, check)
	return open, len(jobs)
}

// runJobsCollect is runJobs but also returns every result (open + closed),
// so callers can print verdict statistics over all of them.
func runJobsCollect(jobs []job, cfg scanConfig, check checker) ([]Result, []Result) {
	jobsCh := make(chan job)
	resultsCh := make(chan Result)

	var wg sync.WaitGroup
	for w := 0; w < cfg.workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobsCh {
				resultsCh <- check(j)
			}
		}()
	}

	// The sender is the rate limiter: one job per tick, if -rate is set.
	go func() {
		var tick <-chan time.Time
		if cfg.rate > 0 {
			t := time.NewTicker(time.Second / time.Duration(cfg.rate))
			defer t.Stop()
			tick = t.C
		}
		for _, j := range jobs {
			if tick != nil {
				<-tick
			}
			jobsCh <- j
		}
		close(jobsCh)
	}()

	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	var open, all []Result
	total := 0
	for r := range resultsCh {
		total++
		all = append(all, r)
		if r.Open {
			open = append(open, r)
			fmt.Printf("OPEN  %s:%d  %dms  [%s] %s\n", r.IP, r.Port, r.LatencyMs, r.Mode, r.Detail)
		}
		if total%1000 == 0 {
			fmt.Printf("... checked %d/%d, %d open\n", total, len(jobs), len(open))
		}
	}
	return open, all
}

// printVerdicts prints a count of each verdict across ALL results
// (open and closed), so a sweep shows clean vs hijacked vs filtered.
func printVerdicts(all []Result) {
	counts := map[string]int{}
	for _, r := range all {
		v := r.Verdict
		if v == "" {
			if r.Open {
				v = "open"
			} else {
				v = "closed"
			}
		}
		counts[v]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Printf("Verdicts: ")
	for i, k := range keys {
		if i > 0 {
			fmt.Printf(", ")
		}
		fmt.Printf("%s=%d", k, counts[k])
	}
	fmt.Println()
}

// printFastest prints the n fastest CLEAN results (or fastest open ones
// if none are clean) — the resolvers worth using first.
func printFastest(open []Result, n int) {
	var clean, rest []Result
	for _, r := range open {
		if r.Verdict == "clean" {
			clean = append(clean, r)
		} else {
			rest = append(rest, r)
		}
	}
	list := clean
	if len(list) == 0 {
		list = rest
	}
	sort.Slice(list, func(i, j int) bool { return list[i].LatencyMs < list[j].LatencyMs })
	if len(list) > n {
		list = list[:n]
	}
	if len(list) == 0 {
		return
	}
	fmt.Printf("\nFastest resolvers (%d shown):\n", len(list))
	for i, r := range list {
		fmt.Printf("  %2d. %s  %dms  [%s]\n", i+1, r.IP, r.LatencyMs, r.Verdict)
	}
}

// runSiteScan tests every domain (resolve + TCP 443 + TLS) with a pool.
func runSiteScan(domains []string, cfg scanConfig) ([]Result, int) {
	jobsCh := make(chan string)
	resultsCh := make(chan []Result)
	var wg sync.WaitGroup
	workers := cfg.workers
	if workers > len(domains) {
		workers = len(domains)
	}
	if workers < 1 {
		workers = 1
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for d := range jobsCh {
				resultsCh <- checkSite(d, cfg.timeout)
			}
		}()
	}
	go func() {
		for _, d := range domains {
			jobsCh <- d
		}
		close(jobsCh)
	}()
	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	var open []Result
	total := 0
	for res := range resultsCh {
		for _, r := range res {
			total++
			if r.Open {
				open = append(open, r)
				fmt.Printf("OPEN  %s:%d  %dms  [%s] %s\n", r.IP, r.Port, r.LatencyMs, r.Mode, r.Detail)
			} else if strings.HasPrefix(r.Detail, "no DNS") {
				fmt.Printf("DOWN  %s  [%s] %s\n", r.IP, r.Mode, r.Detail)
			}
		}
	}
	return open, total
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

func tcpChecker(timeout time.Duration) checker {
	return func(j job) Result { return checkTCP(j.ip, j.port, timeout) }
}

func dnsChecker(timeout time.Duration) checker {
	return func(j job) Result { return checkDNS(j.ip, j.domain, timeout) }
}

func sniChecker(timeout time.Duration) checker {
	return func(j job) Result { return checkSNI(j.ip, j.sni, timeout) }
}

// checkTCP tries a TCP connection to ip:port and measures the time.
func checkTCP(ip string, port int, timeout time.Duration) Result {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprint(port)), timeout)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return Result{IP: ip, Port: port, Open: false, LatencyMs: lat, Mode: "tcp"}
	}
	conn.Close()
	return Result{IP: ip, Port: port, Open: true, LatencyMs: lat, Mode: "tcp"}
}

// buildDNSQuery builds a tiny DNS query packet for domain, type A.
// Kept for the v2 paths; v3 code uses buildDNSQueryType.
func buildDNSQuery(domain string) []byte {
	return buildDNSQueryType(domain, 1, false)
}

// qtypeNum maps a record-type name to its DNS number.
func qtypeNum(name string) (uint16, bool) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "A":
		return 1, true
	case "AAAA":
		return 28, true
	case "TXT":
		return 16, true
	case "MX":
		return 15, true
	case "NS":
		return 2, true
	case "CNAME":
		return 5, true
	}
	return 0, false
}

// parseQtypes turns "A,AAAA,TXT" into DNS type numbers (default A,AAAA).
func parseQtypes(s string) ([]uint16, error) {
	if strings.TrimSpace(s) == "" {
		return []uint16{1, 28}, nil
	}
	var out []uint16
	for _, part := range strings.Split(s, ",") {
		n, ok := qtypeNum(part)
		if !ok {
			return nil, fmt.Errorf("unknown DNS type %q (use A, AAAA, TXT, MX, NS, CNAME)", part)
		}
		out = append(out, n)
	}
	return out, nil
}

// buildDNSQueryType builds a DNS query for domain + qtype.
// With dnssec=true it adds an EDNS0 OPT record with the DO bit set,
// so the reply can carry the AD (authenticated data) bit.
// The query ID is random, so a spoofed reply cannot reuse a fixed ID.
func buildDNSQueryType(domain string, qtype uint16, dnssec bool) []byte {
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		id = [2]byte{0x12, 0x34}
	}
	var q []byte
	q = append(q, id[0], id[1])
	q = append(q, 0x01, 0x00) // flags: recursion desired
	q = append(q, 0x00, 0x01) // QDCOUNT = 1
	q = append(q, 0x00, 0x00) // ANCOUNT = 0
	q = append(q, 0x00, 0x00) // NSCOUNT = 0
	if dnssec {
		q = append(q, 0x00, 0x01) // ARCOUNT = 1 (the OPT record)
	} else {
		q = append(q, 0x00, 0x00) // ARCOUNT = 0
	}
	for _, label := range strings.Split(domain, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00)                        // end of name
	q = append(q, byte(qtype>>8), byte(qtype)) // QTYPE
	q = append(q, 0x00, 0x01)                  // QCLASS = IN
	if dnssec {
		// OPT record: root name, type 41, UDP size 1232,
		// TTL = extended rcode 0, version 0, flags DO bit (0x8000).
		q = append(q, 0x00)
		q = append(q, 0x00, 0x29)
		q = append(q, 0x04, 0xD0) // 1232
		q = append(q, 0x00, 0x00, 0x80, 0x00)
		q = append(q, 0x00, 0x00) // RDLEN = 0
	}
	return q
}

// randomLabel returns a random lowercase DNS label (16 chars, a-z0-9).
// Used for the wildcard-hijack probe: <random>.example.com must NXDOMAIN.
func randomLabel() string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "probe1234567890"
	}
	for i := range b {
		b[i] = letters[int(b[i])%len(letters)]
	}
	return string(b)
}

// readDNSName reads a (possibly compressed) domain name at offset off.
// Returns the name and the offset just after it in the original buffer.
func readDNSName(buf []byte, off int) (string, int, error) {
	var labels []string
	next := off
	jumped := false
	jumps := 0
	for {
		if off >= len(buf) {
			return "", 0, fmt.Errorf("name out of bounds")
		}
		l := int(buf[off])
		if l == 0 {
			off++
			if !jumped {
				next = off
			}
			break
		}
		if l&0xC0 == 0xC0 { // compression pointer
			if off+1 >= len(buf) {
				return "", 0, fmt.Errorf("bad pointer")
			}
			ptr := int(binary.BigEndian.Uint16(buf[off:off+2]) & 0x3FFF)
			if !jumped {
				next = off + 2
			}
			jumped = true
			off = ptr
			jumps++
			if jumps > 10 {
				return "", 0, fmt.Errorf("too many jumps")
			}
			continue
		}
		off++
		if off+l > len(buf) {
			return "", 0, fmt.Errorf("label out of bounds")
		}
		labels = append(labels, string(buf[off:off+l]))
		off += l
	}
	return strings.Join(labels, "."), next, nil
}

// dnsReply is a parsed DNS response with everything v3 needs.
type dnsReply struct {
	rcode   int
	answers int // ANCOUNT
	a       []string
	aaaa    []string
	txt     []string
	ad      bool // AD (authenticated data) bit — upstream did DNSSEC validation
	edns    bool // an OPT record was present in the additional section
}

// parseDNSResponseFull parses a reply: A/AAAA/TXT answers, AD bit, OPT.
func parseDNSResponseFull(buf []byte) (dnsReply, error) {
	var r dnsReply
	if len(buf) < 12 {
		return r, fmt.Errorf("short packet")
	}
	r.ad = buf[3]&0x20 != 0 // AD is bit 5 of the second flags byte
	r.rcode = int(buf[3] & 0x0F)
	qd := int(binary.BigEndian.Uint16(buf[4:6]))
	an := int(binary.BigEndian.Uint16(buf[6:8]))
	ns := int(binary.BigEndian.Uint16(buf[8:10]))
	ar := int(binary.BigEndian.Uint16(buf[10:12]))
	r.answers = an
	off := 12
	skipName := func() error {
		_, off2, err := readDNSName(buf, off)
		if err != nil {
			return err
		}
		off = off2
		return nil
	}
	for i := 0; i < qd; i++ {
		if err := skipName(); err != nil {
			return r, err
		}
		off += 4
		if off > len(buf) {
			return r, fmt.Errorf("question truncated")
		}
	}
	// readRR reads one resource record. In the answer section it collects
	// A/AAAA/TXT; elsewhere it only watches for OPT (type 41).
	readRR := func(wantAnswers bool) error {
		if err := skipName(); err != nil {
			return err
		}
		if off+10 > len(buf) {
			return fmt.Errorf("record truncated")
		}
		typ := binary.BigEndian.Uint16(buf[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(buf[off+8 : off+10]))
		off += 10
		if off+rdlen > len(buf) {
			return fmt.Errorf("rdata truncated")
		}
		if wantAnswers {
			switch typ {
			case 1:
				if rdlen == 4 {
					r.a = append(r.a, net.IP(buf[off:off+4]).String())
				}
			case 28:
				if rdlen == 16 {
					r.aaaa = append(r.aaaa, net.IP(buf[off:off+16]).String())
				}
			case 16:
				p := off
				for p < off+rdlen {
					l := int(buf[p])
					p++
					if p+l > off+rdlen {
						break
					}
					r.txt = append(r.txt, string(buf[p:p+l]))
					p += l
				}
			}
		} else if typ == 41 {
			r.edns = true
		}
		off += rdlen
		return nil
	}
	for i := 0; i < an; i++ {
		if err := readRR(true); err != nil {
			return r, err
		}
	}
	for i := 0; i < ns; i++ {
		if err := readRR(false); err != nil {
			return r, err
		}
	}
	for i := 0; i < ar; i++ {
		if err := readRR(false); err != nil {
			return r, err
		}
	}
	return r, nil
}

// parseDNSResponse reads a DNS reply: response code, answer count and
// the IPv4 addresses in A records. (Thin wrapper over the full parser,
// kept so the v2 paths and tests keep working.)
func parseDNSResponse(buf []byte) (rcode int, answers int, ips []string, err error) {
	r, err := parseDNSResponseFull(buf)
	if err != nil {
		return 0, 0, nil, err
	}
	return r.rcode, r.answers, r.a, nil
}

// queryDNSFull asks one resolver for a domain + qtype and returns the
// full reply (answers, AD bit, EDNS flag).
func queryDNSFull(resolverIP, domain string, qtype uint16, dnssec bool, timeout time.Duration) (dnsReply, error) {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(resolverIP, "53"), timeout)
	if err != nil {
		return dnsReply{}, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(buildDNSQueryType(domain, qtype, dnssec)); err != nil {
		return dnsReply{}, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return dnsReply{}, err
	}
	return parseDNSResponseFull(buf[:n])
}

// controlSet is what trusted control resolvers say about a domain.
// OONI-style: a verdict is only as good as its control — if the control
// itself is unreachable, or the controls disagree, we say so instead of
// calling every resolver "hijacked".
type controlSet struct {
	ok       bool // at least one control answered NOERROR with answers
	single   bool // only one control answered (weaker evidence)
	disagree bool // the controls answered differently from each other
	a        []string
	aaaa     []string
}

// resolveControl asks each control resolver for the domain's A records.
func resolveControl(domain string, controls []string, timeout time.Duration) controlSet {
	var cs controlSet
	seen := map[string]bool{}
	var perControl [][]string
	for _, c := range controls {
		rep, err := queryDNSFull(c, domain, 1, false, timeout)
		if err != nil || rep.rcode != 0 || len(rep.a) == 0 {
			continue
		}
		perControl = append(perControl, rep.a)
		for _, ip := range rep.a {
			if !seen[ip] {
				seen[ip] = true
				cs.a = append(cs.a, ip)
			}
		}
	}
	if len(perControl) == 0 {
		return cs // ok stays false — no usable control
	}
	cs.ok = true
	cs.single = len(perControl) == 1
	if len(perControl) >= 2 {
		overlap := false
		for _, ip := range perControl[0] {
			for _, ip2 := range perControl[1] {
				if ip == ip2 {
					overlap = true
				}
			}
		}
		cs.disagree = !overlap
	}
	return cs
}

// dnsVerdict classifies one resolver's reply against the control.
// replyOK=false means no reply arrived at all (timeout).
// wildcard=true means a random subdomain that must NOT exist got an answer
// — a wildcard hijack, the strongest hijack signal there is.
// Verdicts: clean, hijacked, filtered, refused, timeout, nxdomain,
// servfail, nodata, error, open-unverified.
func dnsVerdict(rep dnsReply, replyOK bool, control controlSet, wildcard bool) (verdict string, open bool) {
	if !replyOK {
		return "timeout", false
	}
	if wildcard {
		return "hijacked", true
	}
	switch rep.rcode {
	case 5:
		return "refused", false
	case 3:
		if control.ok {
			return "filtered", false // control resolves it, this one says NXDOMAIN
		}
		return "nxdomain", false
	case 2:
		if control.ok {
			return "filtered", false
		}
		return "servfail", false
	}
	if rep.rcode != 0 {
		return "error", false
	}
	if rep.answers == 0 || len(rep.a)+len(rep.aaaa) == 0 {
		return "nodata", false // alive and answering, but no records
	}
	if !control.ok || control.disagree {
		return "open-unverified", true // cannot compare: no usable control
	}
	for _, ip := range append(append([]string{}, rep.a...), rep.aaaa...) {
		for _, cip := range control.a {
			if ip == cip {
				return "clean", true
			}
		}
	}
	return "hijacked", true // answers, but none match the control
}

// dialVerdict turns a dial error into a verdict: a real timeout stays
// "timeout"; a refused/closed port is "closed" (instant, not a timeout).
func dialVerdict(err error) string {
	if err == nil {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "closed"
}

// queryDNS asks one resolver for a domain and returns the A-record IPs.
func queryDNS(resolverIP, domain string, timeout time.Duration) (ips []string, rcode, answers int, err error) {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(resolverIP, "53"), timeout)
	if err != nil {
		return nil, 0, 0, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(buildDNSQuery(domain)); err != nil {
		return nil, 0, 0, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, 0, 0, err
	}
	rc, an, list, perr := parseDNSResponse(buf[:n])
	return list, rc, an, perr
}

// checkDNS sends a DNS query (UDP, port 53) to ip and waits for an answer.
// A resolver that answers is "open" — it can resolve names for us.
func checkDNS(ip, domain string, timeout time.Duration) Result {
	start := time.Now()
	conn, err := net.DialTimeout("udp", net.JoinHostPort(ip, "53"), timeout)
	if err != nil {
		return Result{IP: ip, Port: 53, Open: false, LatencyMs: time.Since(start).Milliseconds(), Mode: "dns"}
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(buildDNSQuery(domain)); err != nil {
		return Result{IP: ip, Port: 53, Open: false, LatencyMs: time.Since(start).Milliseconds(), Mode: "dns"}
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	lat := time.Since(start).Milliseconds()
	if err != nil || n < 12 {
		return Result{IP: ip, Port: 53, Open: false, LatencyMs: lat, Mode: "dns"}
	}
	// Bytes 2-3 = flags; low 4 bits = RCODE (0 = NOERROR, 5 = REFUSED, ...).
	// Bytes 6-7 = number of answers.
	rcode := int(buf[3] & 0x0F)
	answers := int(binary.BigEndian.Uint16(buf[6:8]))
	// A resolver is really "working" only if it answers with NOERROR
	// and at least one answer. A REFUSED reply means we reached a DNS
	// server, but it will not resolve for us — so it is not useful.
	detail := fmt.Sprintf("rcode=%s answers=%d", dnsRcodeName(rcode), answers)
	if rcode == 0 && answers > 0 {
		return Result{IP: ip, Port: 53, Open: true, LatencyMs: lat, Mode: "dns", Detail: detail}
	}
	return Result{IP: ip, Port: 53, Open: false, LatencyMs: lat, Mode: "dns", Detail: detail}
}

// dnsRcodeName turns a DNS response code number into a short name.
func dnsRcodeName(code int) string {
	switch code {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", code)
	}
}

// sanMatch checks whether an SNI name is covered by a certificate's SAN
// list (mr-scanner's SAN-aware idea). Returns "match" (exact),
// "wildcard" (via *.domain) or "mismatch".
func sanMatch(sni string, sans []string) string {
	sni = strings.ToLower(sni)
	for _, san := range sans {
		s := strings.ToLower(san)
		if s == sni {
			return "match"
		}
		if strings.HasPrefix(s, "*.") && strings.HasSuffix(sni, s[1:]) {
			rest := strings.TrimSuffix(sni, s[1:])
			if rest != "" && !strings.Contains(rest, ".") {
				return "wildcard"
			}
		}
	}
	return "mismatch"
}

// checkSNI does a TLS handshake to ip:443 using the given SNI name.
// If the handshake completes, the IP accepts that SNI. v3 also records
// the certificate's SAN list and whether the SNI is actually covered by
// it — a handshake that succeeds with the wrong cert is not usable
// for that SNI (verdict sni-mismatch).
func checkSNI(ip, sni string, timeout time.Duration) Result {
	start := time.Now()
	cfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // we only test the handshake, not the cert
	}
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: timeout},
		"tcp", net.JoinHostPort(ip, "443"), cfg,
	)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return Result{IP: ip, Port: 443, Open: false, LatencyMs: lat, Mode: "sni", Detail: "sni=" + sni, Verdict: "timeout"}
	}
	defer conn.Close()
	detail := "sni=" + sni
	verdict := "sni-no-cert"
	if certs := conn.ConnectionState().PeerCertificates; len(certs) > 0 {
		c := certs[0]
		detail += " cert=" + c.Subject.CommonName
		sans := c.DNSNames
		if len(sans) > 0 {
			shown := sans
			extra := ""
			if len(sans) > 5 {
				shown = sans[:5]
				extra = fmt.Sprintf(" +%d more", len(sans)-5)
			}
			detail += " sans=" + strings.Join(shown, ",") + extra
		}
		switch sanMatch(sni, sans) {
		case "match":
			verdict = "sni-match"
		case "wildcard":
			verdict = "sni-wildcard"
		default:
			verdict = "sni-mismatch"
		}
	}
	return Result{IP: ip, Port: 443, Open: true, LatencyMs: lat, Mode: "sni", Detail: detail, Verdict: verdict}
}

// dedupStrings returns the list with duplicates removed, order kept.
func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// deepDNSConfig holds the knobs for a deep resolver check.
type deepDNSConfig struct {
	domain   string
	qtypes   []uint16
	controls []string
	timeout  time.Duration
}

// checkDNSDeep tests one resolver properly (PYDNS-style security check):
// A + AAAA (+ other qtypes) with EDNS/DO, a random-subdomain wildcard
// probe, and a verdict against the trusted control resolvers.
// The control is resolved once per sweep by the caller, not per resolver.
func checkDNSDeep(ip string, dc deepDNSConfig, control controlSet) Result {
	start := time.Now()
	base := Result{IP: ip, Port: 53, Mode: "dns"}
	var allAnswers []string
	var dnssec, edns bool
	var firstReply dnsReply
	var replyOK bool
	for _, qt := range dc.qtypes {
		rep, err := queryDNSFull(ip, dc.domain, qt, true, dc.timeout)
		if err != nil {
			continue
		}
		replyOK = true
		if qt == 1 {
			firstReply = rep
		}
		if rep.ad {
			dnssec = true
		}
		if rep.edns {
			edns = true
		}
		allAnswers = append(allAnswers, rep.a...)
		allAnswers = append(allAnswers, rep.aaaa...)
	}
	base.LatencyMs = time.Since(start).Milliseconds()
	base.Answers = dedupStrings(allAnswers)
	base.DNSSEC = dnssec
	base.EDNS = edns
	if !replyOK {
		base.Verdict = "timeout"
		base.Detail = "no reply"
		return base
	}
	// Wildcard probe: a random subdomain must NXDOMAIN. Any answer = hijack.
	wildcard := false
	wrep, werr := queryDNSFull(ip, randomLabel()+"."+dc.domain, 1, false, dc.timeout)
	if werr == nil && wrep.rcode == 0 && len(wrep.a) > 0 {
		wildcard = true
	}
	verdict, open := dnsVerdict(firstReply, true, control, wildcard)
	// If the A query failed but another type answered, the resolver is
	// still alive — judge on the merged answers instead.
	if !open && len(allAnswers) > 0 {
		merged := dnsReply{rcode: 0, answers: len(allAnswers), a: allAnswers}
		verdict, open = dnsVerdict(merged, true, control, wildcard)
	}
	base.Open = open
	base.Verdict = verdict
	base.Detail = fmt.Sprintf("domain=%s rcode=%s answers=%d verdict=%s", dc.domain, dnsRcodeName(firstReply.rcode), len(allAnswers), verdict)
	if dnssec {
		base.Detail += " dnssec"
	}
	if edns {
		base.Detail += " edns"
	}
	return base
}

// dnsDeepChecker returns a checker that runs the deep resolver test.
func dnsDeepChecker(dc deepDNSConfig, control controlSet) checker {
	return func(j job) Result { return checkDNSDeep(j.ip, dc, control) }
}

// checkDoT tests real DNS-over-TLS on ip:853 (mr-scanner's point: a real
// answer, not just an open port). TLS handshake, one DNS query framed
// with a 2-byte length prefix, then the same verdict logic as UDP DNS.
func checkDoT(ip, domain string, qtypes []uint16, control controlSet, timeout time.Duration) Result {
	start := time.Now()
	base := Result{IP: ip, Port: 853, Mode: "dot"}
	cfg := &tls.Config{ServerName: ip, InsecureSkipVerify: true}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", net.JoinHostPort(ip, "853"), cfg)
	if err != nil {
		base.LatencyMs = time.Since(start).Milliseconds()
		base.Verdict = dialVerdict(err) // refused = "closed", not "timeout"
		base.Detail = "no TLS on 853"
		return base
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	var firstReply dnsReply
	var allAnswers []string
	var replyOK bool
	for _, qt := range qtypes {
		q := buildDNSQueryType(domain, qt, true)
		frame := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(frame, uint16(len(q)))
		copy(frame[2:], q)
		if _, err := conn.Write(frame); err != nil {
			break
		}
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			break
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n <= 0 || n > 65535 {
			break
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(conn, buf); err != nil {
			break
		}
		rep, err := parseDNSResponseFull(buf)
		if err != nil {
			break
		}
		replyOK = true
		if qt == 1 {
			firstReply = rep
		}
		allAnswers = append(allAnswers, rep.a...)
		allAnswers = append(allAnswers, rep.aaaa...)
	}
	base.LatencyMs = time.Since(start).Milliseconds()
	base.Answers = dedupStrings(allAnswers)
	if !replyOK {
		base.Verdict = "timeout"
		base.Detail = "TLS ok, no DNS answer on 853"
		return base
	}
	verdict, open := dnsVerdict(firstReply, true, control, false)
	if !open && len(allAnswers) > 0 {
		merged := dnsReply{rcode: 0, answers: len(allAnswers), a: allAnswers}
		verdict, open = dnsVerdict(merged, true, control, false)
	}
	base.Open = open
	base.Verdict = verdict
	base.Detail = fmt.Sprintf("domain=%s answers=%d verdict=%s", domain, len(allAnswers), verdict)
	return base
}

// dohOneQuery does a single DoH query over a fresh TLS connection
// (Connection: close — one query per connection).
func dohOneQuery(ip, domain string, qtype uint16, timeout time.Duration) (dnsReply, error) {
	cfg := &tls.Config{ServerName: "dns.google", InsecureSkipVerify: true}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", net.JoinHostPort(ip, "443"), cfg)
	if err != nil {
		return dnsReply{}, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	q := buildDNSQueryType(domain, qtype, true)
	enc := base64.RawURLEncoding.EncodeToString(q)
	req := "GET /dns-query?dns=" + enc + " HTTP/1.1\r\n" +
		"Host: dns.google\r\n" +
		"Accept: application/dns-message\r\n" +
		"User-Agent: outage-scanner\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return dnsReply{}, err
	}
	body, status, err := readHTTPBody(conn)
	if err != nil {
		return dnsReply{}, err
	}
	if status != 200 || len(body) < 12 {
		return dnsReply{}, fmt.Errorf("DoH HTTP status %d", status)
	}
	return parseDNSResponseFull(body)
}

// checkDoH tests DNS-over-HTTPS on ip:443: GET /dns-query?dns=<base64url>
// with Accept: application/dns-message. A real DNS answer must come back.
func checkDoH(ip, domain string, qtypes []uint16, control controlSet, timeout time.Duration) Result {
	start := time.Now()
	base := Result{IP: ip, Port: 443, Mode: "doh"}
	var firstReply dnsReply
	var allAnswers []string
	var replyOK bool
	var firstErr error
	for _, qt := range qtypes {
		rep, err := dohOneQuery(ip, domain, qt, timeout)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		replyOK = true
		if qt == 1 {
			firstReply = rep
		}
		allAnswers = append(allAnswers, rep.a...)
		allAnswers = append(allAnswers, rep.aaaa...)
	}
	base.LatencyMs = time.Since(start).Milliseconds()
	base.Answers = dedupStrings(allAnswers)
	if !replyOK {
		base.Verdict = dialVerdict(firstErr) // refused = "closed", not "timeout"
		base.Detail = "no DoH answer on 443"
		return base
	}
	verdict, open := dnsVerdict(firstReply, true, control, false)
	if !open && len(allAnswers) > 0 {
		merged := dnsReply{rcode: 0, answers: len(allAnswers), a: allAnswers}
		verdict, open = dnsVerdict(merged, true, control, false)
	}
	base.Open = open
	base.Verdict = verdict
	base.Detail = fmt.Sprintf("domain=%s answers=%d verdict=%s", domain, len(allAnswers), verdict)
	return base
}

// readHTTPBody reads one HTTP/1.1 response and returns its body + status.
// Handles Content-Length and chunked bodies; anything else is read to EOF.
func readHTTPBody(conn net.Conn) ([]byte, int, error) {
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return nil, 0, err
	}
	var status int
	fmt.Sscanf(statusLine, "HTTP/%*s %d", &status)
	length := -1
	chunked := false
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, status, err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "content-length:") {
			fmt.Sscanf(line, "Content-Length: %d", &length)
		}
		if strings.HasPrefix(lower, "transfer-encoding:") && strings.Contains(lower, "chunked") {
			chunked = true
		}
	}
	if chunked {
		var body []byte
		for {
			sizeLine, err := br.ReadString('\n')
			if err != nil {
				return body, status, err
			}
			sizeLine = strings.TrimSpace(sizeLine)
			n, err := strconv.ParseInt(sizeLine, 16, 64)
			if err != nil || n == 0 {
				// Trailer + final CRLF; ignore errors here.
				br.ReadString('\n')
				return body, status, nil
			}
			chunk := make([]byte, n)
			if _, err := io.ReadFull(br, chunk); err != nil {
				return body, status, err
			}
			body = append(body, chunk...)
			br.ReadString('\n') // trailing CRLF after the chunk
		}
	}
	if length >= 0 {
		body := make([]byte, length)
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, status, err
		}
		return body, status, nil
	}
	body, _ := io.ReadAll(br) // EOF/close: whatever we got is the body
	return body, status, nil
}

// quicVarint encodes a QUIC variable-length integer (RFC 9000 §16).
func quicVarint(n int) []byte {
	switch {
	case n < 64:
		return []byte{byte(n)}
	case n < 16384:
		return []byte{0x40 | byte(n>>8), byte(n)}
	case n < 1073741824:
		return []byte{0x80 | byte(n>>24), byte(n >> 16), byte(n >> 8), byte(n)}
	default:
		return []byte{0xC0, byte(n >> 56), byte(n >> 48), byte(n >> 40), byte(n >> 32), byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

// buildQUICInitial builds a minimal QUIC v1 Initial packet (RFC 9000) for
// the given SNI, padded to 1200 bytes (the minimum client Initial size).
// It is a REACHABILITY probe, not a handshake: any UDP reply proves a
// QUIC stack is listening on 443/UDP. The CRYPTO frame carries a real
// minimal TLS 1.3 ClientHello (SNI + ALPN h3 + x25519 key share).
func buildQUICInitial(sni string) []byte {
	// --- minimal TLS 1.3 ClientHello ---
	var rnd [32]byte
	rand.Read(rnd[:])
	key, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var pub []byte
	if key != nil {
		pub = key.PublicKey().Bytes()
	} else {
		pub = make([]byte, 32)
	}
	var exts []byte
	addExt := func(typ uint16, body []byte) {
		exts = append(exts, byte(typ>>8), byte(typ), byte(len(body)>>8), byte(len(body)))
		exts = append(exts, body...)
	}
	// server_name
	var sn []byte
	sn = append(sn, 0x00, 0x00) // list length (patched below)
	sn = append(sn, 0x00)       // host type
	sn = append(sn, byte(len(sni)>>8), byte(len(sni)))
	sn = append(sn, sni...)
	binary.BigEndian.PutUint16(sn[0:2], uint16(len(sn)-2))
	addExt(0x0000, sn)
	// supported_versions: TLS 1.3
	addExt(0x002b, []byte{0x02, 0x03, 0x04})
	// supported_groups: x25519
	addExt(0x000a, []byte{0x00, 0x02, 0x00, 0x1d})
	// key_share: x25519 + public key
	var ks []byte
	ks = append(ks, 0x00, 0x00) // shares length (patched below)
	ks = append(ks, 0x00, 0x1d)
	ks = append(ks, byte(len(pub)>>8), byte(len(pub)))
	ks = append(ks, pub...)
	binary.BigEndian.PutUint16(ks[0:2], uint16(len(ks)-2))
	addExt(0x0033, ks)
	// signature_algorithms: rsa_pss_rsae_sha256
	addExt(0x000d, []byte{0x00, 0x02, 0x04, 0x03})
	// ALPN: h3
	addExt(0x0010, []byte{0x00, 0x03, 0x02, 'h', '3'})

	var hello []byte
	hello = append(hello, 0x01)             // ClientHello
	hello = append(hello, 0x00, 0x00, 0x00) // length (patched below)
	hello = append(hello, 0x03, 0x03)       // legacy version TLS 1.2
	hello = append(hello, rnd[:]...)
	hello = append(hello, 0x00)       // session id length
	hello = append(hello, 0x00, 0x06) // cipher suites length
	hello = append(hello, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
	hello = append(hello, 0x01, 0x00) // compression methods: null
	hello = append(hello, byte(len(exts)>>8), byte(len(exts)))
	hello = append(hello, exts...)
	hello[1] = byte((len(hello) - 4) >> 16)
	hello[2] = byte((len(hello) - 4) >> 8)
	hello[3] = byte(len(hello) - 4)

	// CRYPTO frame: type 0x06, offset varint, length varint, data.
	var payload []byte
	payload = append(payload, 0x06)
	payload = append(payload, quicVarint(0)...)
	payload = append(payload, quicVarint(len(hello))...)
	payload = append(payload, hello...)

	// --- Initial packet ---
	var dcid [8]byte
	rand.Read(dcid[:])
	var pkt []byte
	pkt = append(pkt, 0xC0) // long header + Initial
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x01)
	pkt = append(pkt, 0x08)
	pkt = append(pkt, dcid[:]...)
	pkt = append(pkt, 0x00)                          // SCID length 0
	pkt = append(pkt, 0x00)                          // token length 0
	pkt = append(pkt, quicVarint(len(payload)+1)...) // length: payload + 1-byte packet number
	pkt = append(pkt, 0x00)                          // packet number
	pkt = append(pkt, payload...)
	// Pad to 1200 bytes (PADDING frames are 0x00).
	for len(pkt) < 1200 {
		pkt = append(pkt, 0x00)
	}
	return pkt
}

// checkQUIC sends a QUIC Initial to ip:443/UDP and waits for any reply.
// Any UDP response means a QUIC stack is listening; silence means not.
func checkQUIC(ip, sni string, timeout time.Duration) Result {
	start := time.Now()
	base := Result{IP: ip, Port: 443, Mode: "quic"}
	conn, err := net.DialTimeout("udp", net.JoinHostPort(ip, "443"), timeout)
	if err != nil {
		base.LatencyMs = time.Since(start).Milliseconds()
		base.Verdict = "no-response"
		base.Detail = "cannot send QUIC Initial"
		return base
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(buildQUICInitial(sni)); err != nil {
		base.LatencyMs = time.Since(start).Milliseconds()
		base.Verdict = "no-response"
		base.Detail = "cannot send QUIC Initial"
		return base
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	base.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		base.Verdict = "no-response"
		base.Detail = "no UDP reply to QUIC Initial"
		return base
	}
	base.Open = true
	base.Verdict = "quic-response"
	base.Detail = fmt.Sprintf("quic reply %d bytes", n)
	return base
}

// checkSite tests one domain: resolve it (system DNS + 8.8.8.8), then
// TCP-connect to each resolved IP on 443 and do a TLS handshake with
// the domain as SNI. Returns one Result per resolved IP (or one DOWN
// result if nothing resolves).
func checkSite(domain string, timeout time.Duration) []Result {
	ips := map[string]string{} // ip -> where it came from
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if sysIPs, err := net.DefaultResolver.LookupIP(ctx, "ip4", domain); err == nil {
		for _, ip := range sysIPs {
			ips[ip.String()] = "system"
		}
	}
	if rips, _, _, err := queryDNS("8.8.8.8", domain, timeout); err == nil {
		for _, ip := range rips {
			if _, ok := ips[ip]; !ok {
				ips[ip] = "8.8.8.8"
			}
		}
	}
	if len(ips) == 0 {
		return []Result{{IP: domain, Port: 443, Open: false, LatencyMs: 0, Mode: "site", Detail: "no DNS answer (system + 8.8.8.8)"}}
	}
	var out []Result
	for ip, via := range ips {
		start := time.Now()
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "443"), timeout)
		if err != nil {
			out = append(out, Result{IP: ip, Port: 443, Open: false, LatencyMs: time.Since(start).Milliseconds(), Mode: "site", Detail: "domain=" + domain + " via=" + via})
			continue
		}
		conn.Close()
		cfg := &tls.Config{ServerName: domain, InsecureSkipVerify: true}
		tconn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", net.JoinHostPort(ip, "443"), cfg)
		lat := time.Since(start).Milliseconds()
		detail := "domain=" + domain + " via=" + via
		if err != nil {
			detail += " tls-failed"
		} else {
			if certs := tconn.ConnectionState().PeerCertificates; len(certs) > 0 {
				detail += " cert=" + certs[0].Subject.CommonName
			}
			tconn.Close()
		}
		out = append(out, Result{IP: ip, Port: 443, Open: true, LatencyMs: lat, Mode: "site", Detail: detail})
	}
	return out
}

// ---------------------------------------------------------------------------
// v3: subdomain bug-host scan + reverse IP (BugScanX ideas, stdlib only)
// ---------------------------------------------------------------------------

// subdomainCandidates builds hostnames prefix.base for each prefix.
func subdomainCandidates(base string, prefixes []string) []string {
	var out []string
	for _, p := range prefixes {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		out = append(out, p+"."+base)
	}
	return out
}

// loadPrefixes reads one subdomain prefix per line (# = comment).
func loadPrefixes(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.ToLower(strings.TrimSpace(sc.Text()))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if fields := strings.Fields(line); len(fields) > 0 {
			line = fields[0]
		}
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no prefixes in %s", path)
	}
	return out, nil
}

// checkSubdomain resolves one candidate host (control + system DNS) and
// does a TLS handshake with the host as SNI on each resolved IP. A host
// that resolves AND completes a handshake with a matching SAN is a
// possible SNI bug-host candidate. Hosts that resolve nowhere return nil.
func checkSubdomain(host string, timeout time.Duration) []Result {
	ips := map[string]string{} // ip -> where it came from
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if sysIPs, err := net.DefaultResolver.LookupIP(ctx, "ip4", host); err == nil {
		for _, ip := range sysIPs {
			ips[ip.String()] = "system"
		}
	}
	if rips, _, _, err := queryDNS("8.8.8.8", host, timeout); err == nil {
		for _, ip := range rips {
			if _, ok := ips[ip]; !ok {
				ips[ip] = "8.8.8.8"
			}
		}
	}
	if len(ips) == 0 {
		return nil
	}
	var out []Result
	for ip, via := range ips {
		r := checkSNI(ip, host, timeout)
		r.Mode = "subdomain"
		r.Detail += " host=" + host + " via=" + via
		out = append(out, r)
	}
	return out
}

// runSubdomainScan tests every candidate host for a base domain.
func runSubdomainScan(base string, prefixes []string, cfg scanConfig) ([]Result, int) {
	hosts := subdomainCandidates(base, prefixes)
	jobsCh := make(chan string)
	resultsCh := make(chan []Result)
	var wg sync.WaitGroup
	workers := cfg.workers
	if workers > len(hosts) {
		workers = len(hosts)
	}
	if workers < 1 {
		workers = 1
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobsCh {
				resultsCh <- checkSubdomain(h, cfg.timeout)
			}
		}()
	}
	go func() {
		for _, h := range hosts {
			jobsCh <- h
		}
		close(jobsCh)
	}()
	go func() {
		wg.Wait()
		close(resultsCh)
	}()
	var open []Result
	total := 0
	for res := range resultsCh {
		for _, r := range res {
			total++
			if r.Open {
				open = append(open, r)
				fmt.Printf("OPEN  %s:%d  %dms  [%s] %s\n", r.IP, r.Port, r.LatencyMs, r.Mode, r.Detail)
			}
		}
	}
	return open, total
}

// runReverse resolves every domain (control + system DNS) and groups the
// domains by resolved IP. An IP that hosts many domains is an SNI
// fronting candidate. Prints a table and saves it to <out>-reverse.txt.
func runReverse(domains []string, cfg scanConfig) {
	byIP := map[string][]string{}
	byIPVia := map[string]string{}
	for _, d := range domains {
		ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout)
		if sysIPs, err := net.DefaultResolver.LookupIP(ctx, "ip4", d); err == nil {
			for _, ip := range sysIPs {
				byIP[ip.String()] = append(byIP[ip.String()], d)
				byIPVia[ip.String()] = "system"
			}
		}
		cancel()
		if rips, _, _, err := queryDNS("8.8.8.8", d, cfg.timeout); err == nil {
			for _, ip := range rips {
				found := false
				for _, dd := range byIP[ip] {
					if dd == d {
						found = true
					}
				}
				if !found {
					byIP[ip] = append(byIP[ip], d)
					byIPVia[ip] = "8.8.8.8"
				}
			}
		}
	}
	type row struct {
		ip      string
		domains []string
	}
	var rows []row
	for ip, ds := range byIP {
		rows = append(rows, row{ip, dedupStrings(ds)})
	}
	sort.Slice(rows, func(i, j int) bool {
		if len(rows[i].domains) != len(rows[j].domains) {
			return len(rows[i].domains) > len(rows[j].domains)
		}
		return rows[i].ip < rows[j].ip
	})
	var b strings.Builder
	fmt.Fprintf(&b, "Reverse IP — %d domains, %d IPs\n", len(domains), len(rows))
	for _, r := range rows {
		fmt.Fprintf(&b, "%s (%d domains, via %s): %s\n", r.ip, len(r.domains), byIPVia[r.ip], strings.Join(r.domains, ", "))
	}
	fmt.Print(b.String())
	if err := os.WriteFile(cfg.out+"-reverse.txt", []byte(b.String()), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "cannot write %s: %v\n", cfg.out+"-reverse.txt", err)
	} else {
		fmt.Printf("Saved to %s-reverse.txt\n", cfg.out)
	}
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

// saveText writes open results as plain text, one per line.
func saveText(path string, open []Result) error {
	var b strings.Builder
	for _, r := range open {
		fmt.Fprintf(&b, "%s:%d open %dms [%s] %s\n", r.IP, r.Port, r.LatencyMs, r.Mode, r.Detail)
	}
	return os.WriteFile(path, []byte(b.String()), 0644)
}

// saveJSON writes open results as a JSON array.
func saveJSON(path string, open []Result) error {
	if open == nil {
		open = []Result{}
	}
	data, err := json.MarshalIndent(open, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// saveCSV writes open results as CSV: ip,port,open,latency_ms,mode,detail,
// verdict,answers,dnssec,edns (v3 columns are empty for older modes).
func saveCSV(path string, open []Result) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	defer w.Flush()
	if err := w.Write([]string{"ip", "port", "open", "latency_ms", "mode", "detail", "verdict", "answers", "dnssec", "edns"}); err != nil {
		return err
	}
	for _, r := range open {
		if err := w.Write([]string{r.IP, strconv.Itoa(r.Port), strconv.FormatBool(r.Open), strconv.FormatInt(r.LatencyMs, 10), r.Mode, r.Detail, r.Verdict, strings.Join(r.Answers, ";"), strconv.FormatBool(r.DNSSEC), strconv.FormatBool(r.EDNS)}); err != nil {
			return err
		}
	}
	return nil
}

// dataPath joins the data dir and a file name.
func dataPath(dir, name string) string {
	return filepath.Join(dir, name)
}

// ---------------------------------------------------------------------------
// Interactive menu (runs when the binary is started with no flags)
// ---------------------------------------------------------------------------

type menuState struct {
	reader   *bufio.Reader
	dataDir  string
	computer bool // running on a personal computer (small scans only)
	inIran   bool // server location (only meaningful when !computer)
	csvOut   bool
	eof      bool // stdin closed — stop the menu
}

func (m *menuState) readLine() string {
	line, err := m.reader.ReadString('\n')
	if err != nil {
		m.eof = true
	}
	return strings.TrimSpace(line)
}

// askChoice prints a numbered list and returns the chosen number (1-based).
// Returns 0 on EOF or empty input (means "back / exit").
func (m *menuState) askChoice(title string, options []string) int {
	fmt.Println()
	fmt.Println(title)
	for i, o := range options {
		fmt.Printf("  %d) %s\n", i+1, o)
	}
	for {
		fmt.Print("انتخاب / choose [number]: ")
		s := m.readLine()
		if m.eof || s == "" {
			return 0
		}
		n, err := strconv.Atoi(s)
		if err == nil && n >= 1 && n <= len(options) {
			return n
		}
		fmt.Printf("Please type a number 1-%d.\n", len(options))
	}
}

func (m *menuState) askInt(prompt string, def, min, max int) int {
	for {
		fmt.Printf("%s [%d]: ", prompt, def)
		s := m.readLine()
		if m.eof || s == "" {
			return def
		}
		n, err := strconv.Atoi(s)
		if err == nil && n >= min && n <= max {
			return n
		}
		fmt.Printf("Please type a number %d-%d.\n", min, max)
	}
}

func (m *menuState) askString(prompt, def string) string {
	fmt.Printf("%s [%s]: ", prompt, def)
	s := m.readLine()
	if m.eof || s == "" {
		return def
	}
	return s
}

func (m *menuState) confirm(prompt string) bool {
	fmt.Printf("%s [y/N]: ", prompt)
	s := strings.ToLower(m.readLine())
	return s == "y" || s == "yes" || s == "بله"
}

func runMenu(dataDir string) {
	m := &menuState{reader: bufio.NewReader(os.Stdin), dataDir: dataDir}
	fmt.Println("==================================================")
	fmt.Println("  outage-scanner v3 — اسکنر قطعی اینترنت")
	fmt.Println("  Find what still works during an outage:")
	fmt.Println("  IPs, DNS resolvers, SNIs and sites.")
	fmt.Println("==================================================")
	fmt.Println("WARNING: only scan ranges you own or are allowed to test.")
	fmt.Println("هشدار: فقط رنج‌هایی را اسکن کنید که اجازه تست آن را دارید.")

	// --- Q1: where is this running? ---
	loc := m.askChoice("Where is this running? / این برنامه کجاست؟", []string{
		"On a server / روی سرور",
		"On my own computer / روی کامپیوتر خودم",
	})
	if loc == 0 {
		fmt.Println("Bye.")
		return
	}
	m.computer = loc == 2
	if m.computer {
		fmt.Println()
		fmt.Println("On a computer: only SMALL and QUICK scans here.")
		fmt.Println("Big sweeps (thousands of IPs/resolvers) need a server.")
		fmt.Println("روی کامپیوتر: فقط اسکن‌های کوچک و سریع. اسکن بزرگ مال سرور است.")
	} else {
		// --- Q2: server in Iran or abroad? ---
		where := m.askChoice("Is the server in Iran or abroad? / سرور ایران است یا خارج؟", []string{
			"Iran / ایران  (outbound view: what can Iran reach?)",
			"Abroad / خارج  (inbound view: which Iran IPs answer the outside?)",
		})
		if where == 0 {
			fmt.Println("Bye.")
			return
		}
		m.inIran = where == 1
		fmt.Println()
		if m.inIran {
			fmt.Println("Plan: OUTBOUND view — test which foreign sites, resolvers")
			fmt.Println("and SNIs are reachable FROM Iran, and scan Iran ranges.")
		} else {
			fmt.Println("Plan: INBOUND view — scan Iran ranges from outside,")
			fmt.Println("test Iran resolvers from outside, test SNIs on Iran IPs.")
		}
	}

	workers := 100
	if m.computer {
		workers = 20
	}
	cfg := scanConfig{workers: workers, timeout: 2 * time.Second, out: "results", dataDir: dataDir}

	// --- scan menu loop ---
	for {
		choice := m.askChoice("What do you want to scan? / چه چیزی را اسکن کنم؟", []string{
			"Quick check — sites + a few resolvers / بررسی سریع",
			"DNS resolver sweep — deep hijack check of data/resolvers.txt",
			"SNI scan — test SNI names against target IPs",
			"TCP scan of Iran ranges — sampled, never the whole country",
			"Full sweep — everything above (takes a while)",
			"Custom CIDR scan — TCP, DNS or SNI on one range",
			"Re-check last open results (results.json)",
			"Subdomain bug-host scan — find SNI candidates for a domain",
			"Reverse IP — which sites share one IP (SNI fronting candidates)",
			"QUIC probe — UDP/443 reachability on target IPs",
			"Exit / خروج",
		})
		if choice == 0 || choice == 11 {
			fmt.Println("Bye.")
			return
		}
		if m.eof {
			return
		}
		switch choice {
		case 1:
			m.menuQuickCheck(cfg)
		case 2:
			m.menuResolverSweep(cfg)
		case 3:
			m.menuSNIScan(cfg)
		case 4:
			m.menuRangesScan(cfg)
		case 5:
			m.menuFullSweep(cfg)
		case 6:
			m.menuCustomCIDR(cfg)
		case 7:
			m.menuRecheck(cfg)
		case 8:
			m.menuSubdomains(cfg)
		case 9:
			m.menuReverse(cfg)
		case 10:
			m.menuQUIC(cfg)
		}
		if m.eof {
			return
		}
		// Ask once whether to also save CSV from now on.
		if !m.csvOut && m.confirm("Also save a CSV file next time? / دفعه بعد CSV هم ذخیره شود؟") {
			m.csvOut = true
			cfg.csvOut = true
		}
	}
}

// menuQuickCheck: sites + the first 100 resolvers.
func (m *menuState) menuQuickCheck(cfg scanConfig) {
	fmt.Println()
	fmt.Println("--- Quick check / بررسی سریع ---")
	sitesFile := dataPath(m.dataDir, "sites.txt")
	domains, err := loadDomains(sitesFile)
	if err != nil {
		fmt.Printf("cannot read %s: %v (run from the project folder?)\n", sitesFile, err)
		return
	}
	fmt.Printf("Testing %d sites...\n", len(domains))
	open, total := runSiteScan(domains, cfg)
	fmt.Printf("Sites: %d checks, %d open.\n", total, len(open))
	all := append([]Result{}, open...)
	resTotal := 0

	resFile := dataPath(m.dataDir, "resolvers.txt")
	ips, _, err := loadIPList(resFile)
	if err != nil {
		fmt.Printf("cannot read %s: %v\n", resFile, err)
	} else {
		n := 100
		if m.computer {
			n = 20
		}
		if len(ips) < n {
			n = len(ips)
		}
		domain := "google.com"
		fmt.Printf("Testing the first %d resolvers with %s...\n", n, domain)
		jobs := make([]job, 0, n)
		for _, ip := range ips[:n] {
			jobs = append(jobs, job{ip: ip, port: 53, domain: domain})
		}
		o2, t2 := runJobs(jobs, cfg, dnsChecker(cfg.timeout))
		fmt.Printf("Resolvers: %d checks, %d open.\n", t2, len(o2))
		all = append(all, o2...)
		resTotal = t2
	}
	finish(all, total+resTotal, cfg)
}

// menuResolverSweep: the whole resolvers file, deep hijack check, rate limit.
func (m *menuState) menuResolverSweep(cfg scanConfig) {
	fmt.Println()
	fmt.Println("--- DNS resolver sweep (deep check) ---")
	fmt.Println("Each resolver gets A + AAAA + a wildcard-hijack probe, and its")
	fmt.Println("answers are compared with trusted controls (8.8.8.8, 1.1.1.1).")
	resFile := dataPath(m.dataDir, "resolvers.txt")
	ips, bad, err := loadIPList(resFile)
	if err != nil {
		fmt.Printf("cannot read %s: %v\n", resFile, err)
		return
	}
	if bad > 0 {
		fmt.Printf("warning: skipped %d invalid lines\n", bad)
	}
	fmt.Printf("The file has %d resolvers. A full sweep takes a while.\n", len(ips))
	if m.computer {
		fmt.Println("On a computer this is NOT recommended — use a server.")
		if !m.confirm("Really run the full sweep here?") {
			return
		}
	}
	domain := m.askString("Probe domain (example.com has one stable answer — best for hijack detection)", "example.com")
	rate := m.askInt("Rate limit, checks per second (0 = unlimited; 200 is polite)", 200, 0, 10000)
	cfg2 := cfg
	cfg2.rate = rate
	control := resolveControl(domain, []string{"8.8.8.8", "1.1.1.1"}, cfg2.timeout)
	if !control.ok {
		fmt.Println("warning: control resolvers did not answer — verdicts will be 'open-unverified'")
	}
	dc := deepDNSConfig{domain: domain, qtypes: []uint16{1, 28}, controls: []string{"8.8.8.8", "1.1.1.1"}, timeout: cfg2.timeout}
	jobs := make([]job, 0, len(ips))
	for _, ip := range ips {
		jobs = append(jobs, job{ip: ip, port: 53, domain: domain})
	}
	open, all := runJobsCollect(jobs, cfg2, dnsDeepChecker(dc, control))
	printVerdicts(all)
	printFastest(open, 10)
	finish(open, len(jobs), cfg2)
}

// menuSNIScan: pick an SNI (or several) and target IPs.
func (m *menuState) menuSNIScan(cfg scanConfig) {
	fmt.Println()
	fmt.Println("--- SNI scan ---")
	sniFile := dataPath(m.dataDir, "sni-candidates.txt")
	cands, _ := loadDomains(sniFile)
	var snis []string
	if len(cands) > 0 {
		opts := append([]string{}, cands...)
		opts = append(opts, "Type my own SNI / خودم می‌نویسم")
		pick := m.askChoice("Which SNI? / کدام SNI؟", opts)
		if pick == 0 {
			return
		}
		if pick == len(opts) {
			snis = []string{m.askString("SNI name", "www.google.com")}
		} else {
			snis = []string{cands[pick-1]}
		}
	} else {
		snis = []string{m.askString("SNI name", "www.google.com")}
	}
	var defTargets string
	if m.computer || m.inIran {
		// Outbound view: handshake to well-known foreign IPs with this SNI.
		defTargets = "1.1.1.1/32,8.8.8.8/32,9.9.9.9/32"
		fmt.Println("Outbound test: TLS handshake to well-known IPs with this SNI.")
	} else {
		// Inbound view: test Iran IPs with this SNI.
		defTargets = "2.57.3.0/24"
		fmt.Println("Inbound test: TLS handshake to Iran IPs with this SNI.")
		fmt.Println("(default is the first range in data/iran-ranges.txt — change it to a range you may test)")
	}
	raw := m.askString("Target CIDR(s), comma-separated", defTargets)
	var ips []string
	for _, c := range strings.Split(raw, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		expanded, err := expandCIDR(c)
		if err != nil {
			fmt.Printf("bad CIDR %q: %v\n", c, err)
			return
		}
		ips = append(ips, expanded...)
	}
	if len(ips) > 65536 {
		fmt.Printf("range too big: %d IPs (max 65536).\n", len(ips))
		return
	}
	var jobs []job
	for _, ip := range ips {
		for _, sni := range snis {
			jobs = append(jobs, job{ip: ip, port: 443, sni: sni})
		}
	}
	fmt.Printf("SNI=%v targets=%d\n", snis, len(ips))
	open, total := runJobs(jobs, cfg, sniChecker(cfg.timeout))
	finish(open, total, cfg)
}

// menuRangesScan: sampled TCP scan of the Iran ranges file.
func (m *menuState) menuRangesScan(cfg scanConfig) {
	fmt.Println()
	fmt.Println("--- TCP scan of Iran ranges (sampled) ---")
	rangesFile := dataPath(m.dataDir, "iran-ranges.txt")
	fmt.Println("The full file has ~10.8 million IPs. We NEVER scan all of it.")
	fmt.Println("The sample comes from BOTH ENDS of each range (use -shuffle")
	fmt.Println("on the command line to randomize the sample).")
	maxDef := 1000
	maxAllowed := 100000
	if m.computer {
		maxDef = 200
		maxAllowed = 500
	}
	maxIPs := m.askInt("How many IPs to sample? / چند IP؟", maxDef, 1, maxAllowed)
	portsStr := m.askString("Ports", "443,53,80")
	ports, err := parsePorts(portsStr)
	if err != nil {
		fmt.Printf("bad ports: %v\n", err)
		return
	}
	ips, err := sampleRanges(rangesFile, maxIPs, false)
	if err != nil {
		fmt.Printf("cannot read %s: %v\n", rangesFile, err)
		return
	}
	var jobs []job
	for _, ip := range ips {
		for _, p := range ports {
			jobs = append(jobs, job{ip: ip, port: p})
		}
	}
	fmt.Printf("Sampled %d IPs x %d ports = %d checks.\n", len(ips), len(ports), len(jobs))
	open, total := runJobs(jobs, cfg, tcpChecker(cfg.timeout))
	finish(open, total, cfg)
}

// menuFullSweep runs quick check + resolver sweep + SNI + ranges sample.
func (m *menuState) menuFullSweep(cfg scanConfig) {
	fmt.Println()
	fmt.Println("--- Full sweep ---")
	fmt.Println("This runs: quick check, full resolver sweep, SNI scan,")
	fmt.Println("and a 1000-IP sample of the Iran ranges. It takes a while.")
	if !m.confirm("Start the full sweep?") {
		return
	}
	var all []Result
	total := 0

	// 1. Sites.
	if domains, err := loadDomains(dataPath(m.dataDir, "sites.txt")); err == nil {
		o, t := runSiteScan(domains, cfg)
		all = append(all, o...)
		total += t
	}
	// 2. Resolvers (rate-limited).
	if ips, _, err := loadIPList(dataPath(m.dataDir, "resolvers.txt")); err == nil {
		cfg2 := cfg
		cfg2.rate = 200
		jobs := make([]job, 0, len(ips))
		for _, ip := range ips {
			jobs = append(jobs, job{ip: ip, port: 53, domain: "google.com"})
		}
		o, t := runJobs(jobs, cfg2, dnsChecker(cfg2.timeout))
		all = append(all, o...)
		total += t
	}
	// 3. SNI on a few well-known IPs.
	sniTargets := []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}
	var jobs []job
	for _, ip := range sniTargets {
		for _, sni := range []string{"www.google.com", "www.microsoft.com", "gaijinent.com"} {
			jobs = append(jobs, job{ip: ip, port: 443, sni: sni})
		}
	}
	o, t := runJobs(jobs, cfg, sniChecker(cfg.timeout))
	all = append(all, o...)
	total += t
	// 4. Ranges sample.
	if ips, err := sampleRanges(dataPath(m.dataDir, "iran-ranges.txt"), 1000, false); err == nil {
		var jobs2 []job
		for _, ip := range ips {
			for _, p := range []int{443, 53, 80} {
				jobs2 = append(jobs2, job{ip: ip, port: p})
			}
		}
		o, t := runJobs(jobs2, cfg, tcpChecker(cfg.timeout))
		all = append(all, o...)
		total += t
	}
	finish(all, total, cfg)
}

// menuCustomCIDR: one CIDR, any mode.
func (m *menuState) menuCustomCIDR(cfg scanConfig) {
	fmt.Println()
	fmt.Println("--- Custom CIDR scan ---")
	cidr := m.askString("CIDR (e.g. 1.2.3.0/24 or 8.8.8.8/32)", "8.8.8.8/32")
	mode := m.askChoice("Mode / حالت", []string{
		"TCP — test ports",
		"DNS — test resolvers with a domain",
		"SNI — test a TLS SNI on port 443",
	})
	if mode == 0 {
		return
	}
	ips, err := expandCIDR(cidr)
	if err != nil {
		fmt.Printf("bad CIDR: %v\n", err)
		return
	}
	if len(ips) > 65536 {
		fmt.Printf("range too big: %d IPs (max 65536).\n", len(ips))
		return
	}
	var jobs []job
	var check checker
	switch mode {
	case 1:
		portsStr := m.askString("Ports", "443,53,80")
		ports, err := parsePorts(portsStr)
		if err != nil {
			fmt.Printf("bad ports: %v\n", err)
			return
		}
		for _, ip := range ips {
			for _, p := range ports {
				jobs = append(jobs, job{ip: ip, port: p})
			}
		}
		check = tcpChecker(cfg.timeout)
	case 2:
		domain := m.askString("Domain to query", "google.com")
		for _, ip := range ips {
			jobs = append(jobs, job{ip: ip, port: 53, domain: domain})
		}
		check = dnsChecker(cfg.timeout)
	case 3:
		sni := m.askString("SNI name", "www.google.com")
		for _, ip := range ips {
			jobs = append(jobs, job{ip: ip, port: 443, sni: sni})
		}
		check = sniChecker(cfg.timeout)
	}
	open, total := runJobs(jobs, cfg, check)
	finish(open, total, cfg)
}

// menuSubdomains: find SNI bug-host candidates for one base domain.
func (m *menuState) menuSubdomains(cfg scanConfig) {
	fmt.Println()
	fmt.Println("--- Subdomain bug-host scan ---")
	fmt.Println("Tries common prefixes (www, api, cdn, ...) on a base domain,")
	fmt.Println("resolves each one, and TLS-tests it as an SNI.")
	base := m.askString("Base domain (e.g. google.com)", "google.com")
	prefixFile := dataPath(m.dataDir, "subdomains.txt")
	prefixes, err := loadPrefixes(prefixFile)
	if err != nil {
		fmt.Printf("cannot read %s: %v\n", prefixFile, err)
		return
	}
	fmt.Printf("Testing %d prefixes on %s...\n", len(prefixes), base)
	open, total := runSubdomainScan(base, prefixes, cfg)
	fmt.Printf("Candidates checked: %d, open: %d.\n", total, len(open))
	finish(open, total, cfg)
}

// menuReverse: group the sites file by resolved IP.
func (m *menuState) menuReverse(cfg scanConfig) {
	fmt.Println()
	fmt.Println("--- Reverse IP ---")
	fmt.Println("Resolves every domain in sites.txt and shows which domains")
	fmt.Println("share one IP — an IP hosting many domains is an SNI")
	fmt.Println("fronting candidate.")
	domains, err := loadDomains(dataPath(m.dataDir, "sites.txt"))
	if err != nil {
		fmt.Printf("cannot read sites.txt: %v\n", err)
		return
	}
	runReverse(domains, cfg)
}

// menuQUIC: UDP/443 QUIC probe on target IPs.
func (m *menuState) menuQUIC(cfg scanConfig) {
	fmt.Println()
	fmt.Println("--- QUIC probe (UDP/443) ---")
	fmt.Println("Sends a QUIC Initial to each target. Any UDP reply means")
	fmt.Println("a QUIC stack is listening there.")
	raw := m.askString("Target CIDR(s), comma-separated", "8.8.8.8/32")
	sni := m.askString("SNI for the QUIC ClientHello", "www.google.com")
	var ips []string
	for _, c := range strings.Split(raw, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		expanded, err := expandCIDR(c)
		if err != nil {
			fmt.Printf("bad CIDR %q: %v\n", c, err)
			return
		}
		ips = append(ips, expanded...)
	}
	if len(ips) > 65536 {
		fmt.Printf("range too big: %d IPs (max 65536).\n", len(ips))
		return
	}
	var jobs []job
	for _, ip := range ips {
		jobs = append(jobs, job{ip: ip, port: 443, sni: sni})
	}
	fmt.Printf("QUIC targets=%d sni=%s\n", len(ips), sni)
	open, total := runJobs(jobs, cfg, func(j job) Result { return checkQUIC(j.ip, j.sni, cfg.timeout) })
	finish(open, total, cfg)
}

// menuRecheck: test only the hosts that were open last time.
func (m *menuState) menuRecheck(cfg scanConfig) {
	fmt.Println()
	fmt.Println("--- Re-check last open results ---")
	path := m.askString("Previous results file", "results.json")
	jobs, err := loadRecheck(path)
	if err != nil {
		fmt.Printf("cannot load %s: %v\n", path, err)
		return
	}
	fmt.Printf("Found %d previously-open targets.\n", len(jobs))
	mode := m.askChoice("Re-check as what? / با کدام حالت؟", []string{
		"TCP — same ports as before",
		"DNS — ask a domain",
		"SNI — TLS handshake with an SNI",
	})
	if mode == 0 {
		return
	}
	var check checker
	switch mode {
	case 1:
		check = tcpChecker(cfg.timeout)
	case 2:
		domain := m.askString("Domain to query", "google.com")
		for i := range jobs {
			jobs[i].port = 53
			jobs[i].domain = domain
		}
		check = dnsChecker(cfg.timeout)
	case 3:
		sni := m.askString("SNI name", "www.google.com")
		for i := range jobs {
			jobs[i].port = 443
			jobs[i].sni = sni
		}
		check = sniChecker(cfg.timeout)
	}
	open, total := runJobs(jobs, cfg, check)
	finish(open, total, cfg)
}
