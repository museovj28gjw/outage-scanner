// outage-scanner v2 — a fast, simple network scanner.
// Stdlib only, no external dependencies.
//
// What it does:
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
	"crypto/tls"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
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
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	Open      bool   `json:"open"`
	LatencyMs int64  `json:"latency_ms"`
	Mode      string `json:"mode"`   // "tcp", "dns", "sni" or "site"
	Detail    string `json:"detail"` // e.g. DNS answer count, TLS certificate name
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
	if *sitesFlag != "" {
		domains, err := loadDomains(*sitesFlag)
		if err != nil {
			fatalf("cannot read sites file %q: %v", *sitesFlag, err)
		}
		fmt.Printf("mode=site file=%s domains=%d workers=%d timeout=%s\n", *sitesFlag, len(domains), cfg.workers, cfg.timeout)
		open, total := runSiteScan(domains, cfg)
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

	// --- resolver sweep mode ---
	if *resolversFlag != "" {
		domain := *dnsFlag
		if domain == "" {
			domain = "google.com"
		}
		ips, bad, err := loadIPList(*resolversFlag)
		if err != nil {
			fatalf("cannot read resolvers file %q: %v", *resolversFlag, err)
		}
		if bad > 0 {
			fmt.Printf("warning: skipped %d invalid lines in %s\n", bad, *resolversFlag)
		}
		jobs := make([]job, 0, len(ips))
		for _, ip := range ips {
			jobs = append(jobs, job{ip: ip, port: 53, domain: domain})
		}
		fmt.Printf("mode=dns-sweep file=%s resolvers=%d domain=%s workers=%d timeout=%s rate=%d/s\n",
			*resolversFlag, len(jobs), domain, cfg.workers, cfg.timeout, cfg.rate)
		guardSize(len(jobs), cfg)
		open, total := runJobs(jobs, cfg, dnsChecker(cfg.timeout))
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

	// --- pick the check: SNI list, single SNI, DNS, or plain TCP ---
	var jobs []job
	var mode string
	var check checker
	switch {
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
	for i := 0; i < take; i++ {
		v := start + uint32(skipFirst+i)
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, v)
		out = append(out, ip.String())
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
		rand.Seed(time.Now().UnixNano())
		rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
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

	var open []Result
	total := 0
	for r := range resultsCh {
		total++
		if r.Open {
			open = append(open, r)
			fmt.Printf("OPEN  %s:%d  %dms  [%s] %s\n", r.IP, r.Port, r.LatencyMs, r.Mode, r.Detail)
		}
		if total%1000 == 0 {
			fmt.Printf("... checked %d/%d, %d open\n", total, len(jobs), len(open))
		}
	}
	return open, total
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
// Header: ID=0x1234, flags=0x0100 (recursion wanted), 1 question.
func buildDNSQuery(domain string) []byte {
	var q []byte
	q = append(q, 0x12, 0x34) // ID
	q = append(q, 0x01, 0x00) // flags: recursion desired
	q = append(q, 0x00, 0x01) // QDCOUNT = 1
	q = append(q, 0x00, 0x00) // ANCOUNT = 0
	q = append(q, 0x00, 0x00) // NSCOUNT = 0
	q = append(q, 0x00, 0x00) // ARCOUNT = 0
	for _, label := range strings.Split(domain, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00)       // end of name
	q = append(q, 0x00, 0x01) // QTYPE = A (1)
	q = append(q, 0x00, 0x01) // QCLASS = IN (1)
	return q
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

// parseDNSResponse reads a DNS reply: response code, answer count and
// the IPv4 addresses in A records.
func parseDNSResponse(buf []byte) (rcode int, answers int, ips []string, err error) {
	if len(buf) < 12 {
		return 0, 0, nil, fmt.Errorf("short packet")
	}
	rcode = int(buf[3] & 0x0F)
	qd := int(binary.BigEndian.Uint16(buf[4:6]))
	an := int(binary.BigEndian.Uint16(buf[6:8]))
	answers = an
	off := 12
	for i := 0; i < qd; i++ {
		_, off2, err := readDNSName(buf, off)
		if err != nil {
			return rcode, an, nil, err
		}
		off = off2 + 4 // QTYPE + QCLASS
		if off > len(buf) {
			return rcode, an, nil, fmt.Errorf("question truncated")
		}
	}
	for i := 0; i < an; i++ {
		_, off2, err := readDNSName(buf, off)
		if err != nil {
			return rcode, an, ips, err
		}
		off = off2
		if off+10 > len(buf) {
			return rcode, an, ips, fmt.Errorf("answer truncated")
		}
		typ := binary.BigEndian.Uint16(buf[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(buf[off+8 : off+10]))
		off += 10
		if off+rdlen > len(buf) {
			return rcode, an, ips, fmt.Errorf("rdata truncated")
		}
		if typ == 1 && rdlen == 4 {
			ips = append(ips, net.IP(buf[off:off+4]).String())
		}
		off += rdlen
	}
	return rcode, an, ips, nil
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

// checkSNI does a TLS handshake to ip:443 using the given SNI name.
// If the handshake completes, the IP accepts that SNI.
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
		return Result{IP: ip, Port: 443, Open: false, LatencyMs: lat, Mode: "sni", Detail: "sni=" + sni}
	}
	defer conn.Close()
	detail := "sni=" + sni
	if certs := conn.ConnectionState().PeerCertificates; len(certs) > 0 {
		detail += " cert=" + certs[0].Subject.CommonName
	}
	return Result{IP: ip, Port: 443, Open: true, LatencyMs: lat, Mode: "sni", Detail: detail}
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

// saveCSV writes open results as CSV: ip,port,open,latency_ms,mode,detail.
func saveCSV(path string, open []Result) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	defer w.Flush()
	if err := w.Write([]string{"ip", "port", "open", "latency_ms", "mode", "detail"}); err != nil {
		return err
	}
	for _, r := range open {
		if err := w.Write([]string{r.IP, strconv.Itoa(r.Port), strconv.FormatBool(r.Open), strconv.FormatInt(r.LatencyMs, 10), r.Mode, r.Detail}); err != nil {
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
	fmt.Println("  outage-scanner v2 — اسکنر قطعی اینترنت")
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
			"DNS resolver sweep — all resolvers in data/resolvers.txt",
			"SNI scan — test SNI names against target IPs",
			"TCP scan of Iran ranges — sampled, never the whole country",
			"Full sweep — everything above (takes a while)",
			"Custom CIDR scan — TCP, DNS or SNI on one range",
			"Re-check last open results (results.json)",
			"Exit / خروج",
		})
		if choice == 0 || choice == 8 {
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

// menuResolverSweep: the whole resolvers file, with a rate limit.
func (m *menuState) menuResolverSweep(cfg scanConfig) {
	fmt.Println()
	fmt.Println("--- DNS resolver sweep ---")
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
	domain := m.askString("Domain to ask each resolver (google.com tests general resolving)", "google.com")
	rate := m.askInt("Rate limit, checks per second (0 = unlimited; 200 is polite)", 200, 0, 10000)
	cfg2 := cfg
	cfg2.rate = rate
	jobs := make([]job, 0, len(ips))
	for _, ip := range ips {
		jobs = append(jobs, job{ip: ip, port: 53, domain: domain})
	}
	open, total := runJobs(jobs, cfg2, dnsChecker(cfg2.timeout))
	finish(open, total, cfg2)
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
	fmt.Println("This takes a sample from the start of the file (use -shuffle")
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
