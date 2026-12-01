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
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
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
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	Tag       string   `json:"tag,omitempty"`     // v4: -tag label (where the scan ran from)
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
	tag     string // v4: -tag label stamped on every result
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
	quicFlag := flag.Bool("quic", false, "QUIC probe: send a QUIC Initial to UDP/443 instead of TCP (works with -cidr and with -sites)")
	subdomainsFlag := flag.String("subdomains", "", "subdomain bug-host scan for a base domain, e.g. example.com")
	subdomainsFileFlag := flag.String("subdomains-file", "", "prefix list for -subdomains (default data/subdomains.txt)")
	reverseFlag := flag.Bool("reverse", false, "reverse IP: group -sites domains by resolved IP")
	// --- v4 flags ---
	tagFlag := flag.String("tag", "", "label for this scan (e.g. foreign-server), saved in results.json")
	dns2Flag := flag.String("dns2", "", "second probe domain for resolver sweeps (accuracy: a resolver must answer both), e.g. cloudflare.com")
	diffFlag := flag.String("diff", "", "diff mode: compare two results files, e.g. -diff old.json,new.json (no scan, just the changes)")
	// --- menu flag ---
	menuFlag := flag.Bool("menu", false, "interactive menu: every scan from a numbered list, no other flags needed (also starts with no flags at all)")
	flag.Parse()

	// -menu always opens the menu. With no flags at all the menu opens
	// too — but only when stdin is a real terminal (typing the bare
	// binary name in an SSH session, e.g. just `outage-scanner`).
	// Piped / non-terminal stdin with no flags is almost certainly a
	// mistake, so print usage instead of waiting on a dead input.
	setFlags := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	// Resolve the data folder once: explicit -data wins, else ./data,
	// else the installed location. Both the menu and the flags use it.
	dataDir := resolveDataDir(*dataFlag, setFlags["data"])
	if *menuFlag {
		runMenu(dataDir)
		return
	}
	if len(setFlags) == 0 {
		if stdinIsTerminal() {
			runMenu(dataDir)
			return
		}
		fmt.Fprintln(os.Stderr, "no scan flags given and stdin is not a terminal — nothing to do.")
		flag.Usage()
		os.Exit(2)
	}

	cfg := scanConfig{
		workers: *workersFlag,
		timeout: *timeoutFlag,
		rate:    *rateFlag,
		out:     *outFlag,
		csvOut:  *csvFlag,
		yes:     *yesFlag,
		dataDir: dataDir,
		tag:     *tagFlag,
	}

	// --- diff mode (v4): compare two results files, no scan ---
	if *diffFlag != "" {
		parts := strings.SplitN(*diffFlag, ",", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			fatalf("-diff needs two files: -diff old.json,new.json")
		}
		if err := runDiff(parts[0], parts[1]); err != nil {
			fatalf("%v", err)
		}
		return
	}

	// --- site mode ---
	if *sitesFlag != "" && !*reverseFlag { // -reverse takes the -sites file instead
		domains, err := loadDomains(*sitesFlag)
		if err != nil {
			fatalf("cannot read sites file %q: %v", *sitesFlag, err)
		}
		check := checkSite
		mode := "site"
		if *quicFlag {
			check = checkSiteQUIC
			mode = "site-quic"
		}
		fmt.Printf("mode=%s file=%s domains=%d workers=%d timeout=%s\n", mode, *sitesFlag, len(domains), cfg.workers, cfg.timeout)
		open, all, total := runSiteScan(domains, cfg, check)
		finish(open, all, total, cfg)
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
		open, all, total := runSubdomainScan(*subdomainsFlag, prefixes, cfg)
		finish(open, all, total, cfg)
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
		open, all, total := runJobs(jobs, cfg, check)
		finish(open, all, total, cfg)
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
		ips, bad, err := loadIPList(*resolversFlag)
		if err != nil {
			fatalf("cannot read resolvers file %q: %v", *resolversFlag, err)
		}
		if bad > 0 {
			fmt.Printf("warning: skipped %d invalid lines in %s\n", bad, *resolversFlag)
		}
		fmt.Printf("mode=dns-sweep file=%s resolvers=%d domain=%s qtypes=%s workers=%d timeout=%s rate=%d/s dot=%v doh=%v\n",
			*resolversFlag, len(ips), domain, *qtypesFlag, cfg.workers, cfg.timeout, cfg.rate, *dotFlag, *dohFlag)
		guardSize(len(ips), cfg)
		opts := resolverSweepOptions{
			domain:   domain,
			dns2:     *dns2Flag,
			qtypes:   qtypes,
			controls: strings.Split(*controlFlag, ","),
			dot:      *dotFlag,
			doh:      *dohFlag,
		}
		open, all, total := runResolverSweep(ips, opts, cfg)
		finish(open, all, total, cfg)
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
		var open, all []Result
		total := 0
		if *dotFlag {
			fmt.Printf("mode=dot list=%s ips=%d domain=%s workers=%d timeout=%s\n", *listFlag, len(ips), domain, cfg.workers, cfg.timeout)
			o, a := runOneDotDoh(ips, domain, cfg, 853, func(j job) Result { return checkDoT(j.ip, domain, qtypes, control, cfg.timeout) })
			open = append(open, o...)
			all = append(all, a...)
			total += len(ips)
		}
		if *dohFlag {
			fmt.Printf("mode=doh list=%s ips=%d domain=%s workers=%d timeout=%s\n", *listFlag, len(ips), domain, cfg.workers, cfg.timeout)
			o, a := runOneDotDoh(ips, domain, cfg, 443, func(j job) Result { return checkDoH(j.ip, domain, qtypes, control, cfg.timeout) })
			open = append(open, o...)
			all = append(all, a...)
			total += len(ips)
		}
		finish(open, all, total, cfg)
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
	open, all, total := runJobs(jobs, cfg, check)
	finish(open, all, total, cfg)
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
		fatalf("اسکن خیلی بزرگ است: %d بررسی (حد %d). رنج را کوچک‌تر کن، -max-ips را کم کن، یا اگر واقعاً همین را می‌خواهی -yes بده.", jobs, hardLimit)
	}
	if jobs > 100000 {
		fmt.Printf("هشدار: اسکن بزرگ — %d بررسی. کمی طول می‌کشد و ترافیک زیادی می‌سازد.\n", jobs)
	}
}

// finish prints the summary and saves the open results.
// finish saves the OPEN results (as before) plus, new in v4, ALL results
// with their verdicts — hijacked/filtered/refused/timeout included —
// to <out>-verdicts.json (and <out>-verdicts.csv with -csv). The open
// files keep their old format so existing tooling still works.
func finish(open, all []Result, total int, cfg scanConfig) {
	// Stamp the -tag label on every result before saving (v4).
	if cfg.tag != "" {
		for i := range open {
			open[i].Tag = cfg.tag
		}
		for i := range all {
			all[i].Tag = cfg.tag
		}
	}
	fmt.Printf("\nتمام شد: %d بررسی، %d باز.\n", total, len(open))
	if err := saveText(cfg.out+".txt", open); err != nil {
		fmt.Fprintf(os.Stderr, "نتوانستم %s را بنویسم: %v\n", cfg.out+".txt", err)
	}
	if err := saveJSON(cfg.out+".json", open); err != nil {
		fmt.Fprintf(os.Stderr, "نتوانستم %s را بنویسم: %v\n", cfg.out+".json", err)
	}
	fmt.Printf("نتیجه‌های باز در %s.txt و %s.json ذخیره شد\n", cfg.out, cfg.out)
	if err := saveJSON(cfg.out+"-verdicts.json", all); err != nil {
		fmt.Fprintf(os.Stderr, "نتوانستم %s را بنویسم: %v\n", cfg.out+"-verdicts.json", err)
	} else {
		fmt.Printf("همه‌ی %d رأی در %s-verdicts.json ذخیره شد\n", len(all), cfg.out)
	}
	if cfg.csvOut {
		if err := saveCSV(cfg.out+".csv", open); err != nil {
			fmt.Fprintf(os.Stderr, "نتوانستم %s را بنویسم: %v\n", cfg.out+".csv", err)
		} else {
			fmt.Printf("نتیجه‌های باز در %s.csv ذخیره شد\n", cfg.out)
		}
		if err := saveCSV(cfg.out+"-verdicts.csv", all); err != nil {
			fmt.Fprintf(os.Stderr, "نتوانستم %s را بنویسم: %v\n", cfg.out+"-verdicts.csv", err)
		} else {
			fmt.Printf("همه‌ی رأی‌ها در %s-verdicts.csv ذخیره شد\n", cfg.out)
		}
	}
}

// ---------------------------------------------------------------------------
// Target lists
// ---------------------------------------------------------------------------

// maxCIDRSize is the largest range expandCIDR will build (65536 = a /16).
// Anything bigger must be sampled with -ranges instead.
const maxCIDRSize = 65536

// expandCIDR turns "1.2.3.0/24" into a list of IP strings.
// For normal ranges it skips the network and broadcast address.
// v4: the given IP is masked to the network address first, so
// "1.2.3.5/30" starts at 1.2.3.4 and never scans outside the range.
// IPv6 is rejected with a clear error (the scanner is IPv4-only), and
// the size guard runs BEFORE building the list, so a /8 is refused
// without allocating 16 million strings.
func expandCIDR(cidr string) ([]string, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	if ipnet.IP.To4() == nil {
		return nil, fmt.Errorf("IPv6 CIDR %q not supported (scanner is IPv4-only)", cidr)
	}
	ones, bits := ipnet.Mask.Size()
	hostBits := bits - ones
	if hostBits > 16 {
		return nil, fmt.Errorf("range too big: /%d has %d IPs (max %d). Use a smaller CIDR or -ranges with -max-ips.", ones, 1<<uint(hostBits), maxCIDRSize)
	}
	count := 1 << hostBits // 2^hostBits, e.g. /24 -> 256
	base := binary.BigEndian.Uint32(ipnet.IP.To4())

	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		// Skip network (.0) and broadcast (.255) for ranges bigger than /31.
		if count > 2 && (i == 0 || i == count-1) {
			continue
		}
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, base+uint32(i))
		out = append(out, ip.String())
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
	if ipnet.IP.To4() == nil {
		return nil, fmt.Errorf("IPv6 CIDR %q not supported (scanner is IPv4-only)", cidr)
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
// sampleRanges takes up to maxIPs IPs from a file of CIDRs, STRATIFIED:
// every range gets a fair share instead of the first ranges swallowing
// the whole sample (v3 took IPs in file order, so a 1000-IP sample came
// only from the first 2 of 1976 Iran ranges). cidrIPs is prefix-stable
// (it walks lo,hi,lo+1,hi-1,...), so taking a larger n from a range
// and skipping the first `taken` entries yields exactly the new IPs.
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
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("no CIDRs in %s", path)
	}
	// Per-range usable size (so we know which ranges still have IPs).
	usable := make([]int, len(cidrs))
	for i, c := range cidrs {
		_, ipnet, _ := net.ParseCIDR(c)
		ones, bits := ipnet.Mask.Size()
		count := 1 << uint(bits-ones)
		u := count
		if count > 2 {
			u -= 2 // skip network + broadcast
		}
		if u < 0 {
			u = 0
		}
		usable[i] = u
	}
	// Pass 1: a fair quota from every range.
	quota := maxIPs / len(cidrs)
	if quota < 1 {
		quota = 1
	}
	taken := make([]int, len(cidrs))
	var out []string
	for i, c := range cidrs {
		if len(out) >= maxIPs {
			break
		}
		n := quota
		if n > usable[i] {
			n = usable[i]
		}
		if n > maxIPs-len(out) {
			n = maxIPs - len(out)
		}
		ips, err := cidrIPs(c, n)
		if err != nil {
			return nil, err
		}
		out = append(out, ips...)
		taken[i] = len(ips)
	}
	// Pass 2+: ranges with spare capacity give more, round-robin, until
	// the sample is full or every range is exhausted.
	for len(out) < maxIPs {
		progress := false
		for i, c := range cidrs {
			if len(out) >= maxIPs {
				break
			}
			if taken[i] >= usable[i] {
				continue
			}
			extra := 1
			if extra > maxIPs-len(out) {
				extra = maxIPs - len(out)
			}
			ips, err := cidrIPs(c, taken[i]+extra)
			if err != nil {
				return nil, err
			}
			out = append(out, ips[taken[i]:]...)
			taken[i] = len(ips)
			progress = true
		}
		if !progress {
			break
		}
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
func runJobs(jobs []job, cfg scanConfig, check checker) ([]Result, []Result, int) {
	open, all := runJobsCollect(jobs, cfg, check)
	return open, all, len(jobs)
}

// rateTicker returns a tick channel that fires cfg.rate times per second
// (the -rate limiter), or nil when -rate is not set (unlimited). The
// returned func stops the ticker. v3 only rate-limited runJobs; site,
// subdomain and reverse scans sent as fast as possible (item 17).
func rateTicker(cfg scanConfig) (<-chan time.Time, func()) {
	if cfg.rate <= 0 {
		return nil, func() {}
	}
	t := time.NewTicker(time.Second / time.Duration(cfg.rate))
	return t.C, t.Stop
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
	tick, stopTick := rateTicker(cfg)
	go func() {
		defer stopTick()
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

// loadResultsJSON reads a results.json file (the array finish() writes).
func loadResultsJSON(path string) ([]Result, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var res []Result
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, err
	}
	return res, nil
}

// runDiff compares two results files (v4, -diff old.json,new.json) and
// prints what changed since the first run: newly open, newly closed,
// and verdict changes (e.g. clean -> hijacked). Results are keyed by
// ip:port:mode so the same target is compared with itself.
// It returns an error instead of exiting, so the menu can report a bad
// file and go back to the list (the CLI turns the error into fatalf).
func runDiff(oldPath, newPath string) error {
	oldRes, err := loadResultsJSON(oldPath)
	if err != nil {
		return fmt.Errorf("cannot read %s: %v", oldPath, err)
	}
	newRes, err := loadResultsJSON(newPath)
	if err != nil {
		return fmt.Errorf("cannot read %s: %v", newPath, err)
	}
	type key struct {
		ip   string
		port int
		mode string
	}
	oldMap := map[key]Result{}
	for _, r := range oldRes {
		oldMap[key{r.IP, r.Port, r.Mode}] = r
	}
	newMap := map[key]Result{}
	for _, r := range newRes {
		newMap[key{r.IP, r.Port, r.Mode}] = r
	}
	var added, removed []Result
	type change struct {
		k          key
		oldVerdict string
		newVerdict string
		oldOpen    bool
		newOpen    bool
	}
	var changed []change
	for k, nr := range newMap {
		or, ok := oldMap[k]
		if !ok {
			added = append(added, nr)
			continue
		}
		if or.Open != nr.Open || or.Verdict != nr.Verdict {
			changed = append(changed, change{k, or.Verdict, nr.Verdict, or.Open, nr.Open})
		}
	}
	for k, or := range oldMap {
		if _, ok := newMap[k]; !ok {
			removed = append(removed, or)
		}
	}
	nNewOpen, nNewClosed := 0, 0
	for _, r := range added {
		if r.Open {
			nNewOpen++
		}
	}
	for _, c := range changed {
		if c.oldOpen && !c.newOpen {
			nNewClosed++
		}
		if !c.oldOpen && c.newOpen {
			nNewOpen++
		}
	}
	fmt.Printf("Diff: %s (%d results) -> %s (%d results)\n", oldPath, len(oldRes), newPath, len(newRes))
	fmt.Printf("Summary: +%d open, -%d closed, %d verdict changes, %d gone\n", nNewOpen, nNewClosed, len(changed), len(removed))
	if nNewOpen > 0 {
		fmt.Println("\nNewly open:")
		for _, r := range added {
			if r.Open {
				fmt.Printf("  + %s:%d [%s] %s %s\n", r.IP, r.Port, r.Mode, r.Verdict, r.Detail)
			}
		}
		for _, c := range changed {
			if !c.oldOpen && c.newOpen {
				fmt.Printf("  + %s:%d [%s] %s (was %s)\n", c.k.ip, c.k.port, c.k.mode, c.newVerdict, c.oldVerdict)
			}
		}
	}
	if len(changed) > 0 {
		fmt.Println("\nVerdict changed:")
		for _, c := range changed {
			fmt.Printf("  ~ %s:%d [%s] %s (open=%v) -> %s (open=%v)\n", c.k.ip, c.k.port, c.k.mode, c.oldVerdict, c.oldOpen, c.newVerdict, c.newOpen)
		}
	}
	if len(removed) > 0 {
		fmt.Println("\nGone (in old, not in new):")
		for _, r := range removed {
			fmt.Printf("  - %s:%d [%s] %s\n", r.IP, r.Port, r.Mode, r.Verdict)
		}
	}
	return nil
}

// resolverSweepOptions holds the knobs for a deep resolver sweep.
type resolverSweepOptions struct {
	domain   string
	dns2     string // second probe domain (v4), "" = none
	qtypes   []uint16
	controls []string
	dot      bool // also test DoT on 853 for the same IPs
	doh      bool // also test DoH on 443 for the same IPs
}

// runResolverSweep runs the deep resolver sweep (v3/v4) over ips: A +
// AAAA (+ qtypes) with EDNS/DO, a wildcard-hijack probe, verdicts
// against the trusted control resolvers, optional DoT / DoH on the same
// IPs, and an optional second probe domain. It is the same code the
// -resolvers flag uses — the menu calls it too, so a sweep behaves
// identically from the menu and from the command line.
func runResolverSweep(ips []string, opts resolverSweepOptions, cfg scanConfig) ([]Result, []Result, int) {
	control := resolveControl(opts.domain, opts.controls, cfg.timeout)
	if !control.ok {
		fmt.Printf("warning: control resolvers %v did not answer — verdicts will be 'open-unverified'\n", opts.controls)
	}
	dc := deepDNSConfig{domain: opts.domain, qtypes: opts.qtypes, controls: opts.controls, timeout: cfg.timeout}
	jobs := make([]job, 0, len(ips))
	for _, ip := range ips {
		jobs = append(jobs, job{ip: ip, port: 53, domain: opts.domain})
	}
	open, all := runJobsCollect(jobs, cfg, dnsDeepChecker(dc, control))
	printVerdicts(all)
	printFastest(open, 10)
	total := len(jobs)
	// Optional DoT / DoH on the same IPs.
	if opts.dot {
		fmt.Println("--- DoT (853) ---")
		dotCheck := func(j job) Result { return checkDoT(j.ip, opts.domain, opts.qtypes, control, cfg.timeout) }
		o2, a2 := runOneDotDoh(ips, opts.domain, cfg, 853, dotCheck)
		open = append(open, o2...)
		all = append(all, a2...)
		total += len(ips)
	}
	if opts.doh {
		fmt.Println("--- DoH (443) ---")
		dohCheck := func(j job) Result { return checkDoH(j.ip, opts.domain, opts.qtypes, control, cfg.timeout) }
		o2, a2 := runOneDotDoh(ips, opts.domain, cfg, 443, dohCheck)
		open = append(open, o2...)
		all = append(all, a2...)
		total += len(ips)
	}
	// Second probe domain (v4, -dns2): the same resolvers against a
	// second domain. A resolver that hijacks one domain but not the
	// other is suspicious; two domains make the verdicts more accurate.
	if opts.dns2 != "" {
		fmt.Printf("--- Second probe domain: %s ---\n", opts.dns2)
		control2 := resolveControl(opts.dns2, opts.controls, cfg.timeout)
		dc2 := dc
		dc2.domain = opts.dns2
		o2, a2 := runJobsCollect(jobs, cfg, dnsDeepChecker(dc2, control2))
		printVerdicts(a2)
		open = append(open, o2...)
		all = append(all, a2...)
		total += len(jobs)
	}
	return open, all, total
}

// runOneDotDoh runs one DoT (port 853) or DoH (port 443) pass over ips
// with the given per-job check, and prints the verdict counts.
// Shared by the -dot / -doh flags, the resolver sweep and the menu.
func runOneDotDoh(ips []string, domain string, cfg scanConfig, port int, check checker) ([]Result, []Result) {
	jobs := make([]job, 0, len(ips))
	for _, ip := range ips {
		jobs = append(jobs, job{ip: ip, port: port, domain: domain})
	}
	open, all := runJobsCollect(jobs, cfg, check)
	printVerdicts(all)
	return open, all
}

// countOpen counts open results in a slice.
func countOpen(rs []Result) int {
	n := 0
	for _, r := range rs {
		if r.Open {
			n++
		}
	}
	return n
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

// runSiteScan tests every domain with the given checker (checkSite for
// TCP+TLS, checkSiteQUIC for QUIC) using a worker pool.
func runSiteScan(domains []string, cfg scanConfig, check func(string, time.Duration) []Result) ([]Result, []Result, int) {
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
				resultsCh <- check(d, cfg.timeout)
			}
		}()
	}
	// The sender is the rate limiter: one domain per tick, if -rate is set.
	tick, stopTick := rateTicker(cfg)
	go func() {
		defer stopTick()
		for _, d := range domains {
			if tick != nil {
				<-tick
			}
			jobsCh <- d
		}
		close(jobsCh)
	}()
	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	var open, all []Result
	total := 0
	for res := range resultsCh {
		for _, r := range res {
			total++
			all = append(all, r)
			if r.Open {
				open = append(open, r)
				fmt.Printf("OPEN  %s:%d  %dms  [%s] %s\n", r.IP, r.Port, r.LatencyMs, r.Mode, r.Detail)
			} else if strings.HasPrefix(r.Detail, "no DNS") {
				fmt.Printf("DOWN  %s  [%s] %s\n", r.IP, r.Mode, r.Detail)
			}
		}
	}
	return open, all, total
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
// dnsClient is one connected UDP socket to a resolver, reused for every
// query of a single check (item 19). v3 opened a fresh socket per query.
// A connected UDP socket is bound to one peer, so one socket per
// (resolver, check) is the practical sharing unit: checkDNSDeep's A +
// AAAA + wildcard probes and resolveControl's A + AAAA all ride on one.
type dnsClient struct {
	conn    net.Conn
	timeout time.Duration
}

// newDNSClient dials one UDP socket to a resolver.
func newDNSClient(resolverIP string, timeout time.Duration) (*dnsClient, error) {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(resolverIP, "53"), timeout)
	if err != nil {
		return nil, err
	}
	return &dnsClient{conn: conn, timeout: timeout}, nil
}

func (c *dnsClient) close() { c.conn.Close() }

// query sends one DNS query over the shared socket and parses the reply.
// One retry on timeout (item 8): a lost UDP packet must not mark a
// live resolver dead. Non-timeout errors are returned at once.
func (c *dnsClient) query(domain string, qtype uint16, dnssec bool) (dnsReply, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		c.conn.SetDeadline(time.Now().Add(c.timeout))
		if _, err := c.conn.Write(buildDNSQueryType(domain, qtype, dnssec)); err != nil {
			return dnsReply{}, err
		}
		buf := make([]byte, 4096)
		n, err := c.conn.Read(buf)
		if err != nil {
			lastErr = err
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return dnsReply{}, err
		}
		return parseDNSResponseFull(buf[:n])
	}
	return dnsReply{}, lastErr
}

// queryEDNS tries the DO-bit query first; if it gets no answer at all,
// it retries once with a plain query before giving up (item 9: some
// resolvers drop DO-bit queries entirely, and that is not a dead resolver).
func (c *dnsClient) queryEDNS(domain string, qtype uint16) (dnsReply, error) {
	rep, err := c.query(domain, qtype, true)
	if err != nil {
		rep, err = c.query(domain, qtype, false)
	}
	return rep, err
}

// queryDNSFull asks one resolver for one qtype and returns the full reply.
// A thin wrapper over dnsClient for single-query callers.
func queryDNSFull(resolverIP, domain string, qtype uint16, dnssec bool, timeout time.Duration) (dnsReply, error) {
	c, err := newDNSClient(resolverIP, timeout)
	if err != nil {
		return dnsReply{}, err
	}
	defer c.close()
	return c.query(domain, qtype, dnssec)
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
// resolveControl asks each control resolver for the domain's A and AAAA
// records (item 11: v3 fetched A only, so a resolver answering only
// AAAA could never match the control). The controls are queried in
// parallel (item 18: v3 asked them one by one), one shared dnsClient
// socket per control for both qtypes.
func resolveControl(domain string, controls []string, timeout time.Duration) controlSet {
	var cs controlSet
	type ctrlResult struct {
		a, aaaa []string
		ok      bool
	}
	results := make([]ctrlResult, len(controls))
	var wg sync.WaitGroup
	for i, c := range controls {
		wg.Add(1)
		go func(i int, c string) {
			defer wg.Done()
			client, err := newDNSClient(c, timeout)
			if err != nil {
				return
			}
			defer client.close()
			var r ctrlResult
			if rep, err := client.query(domain, 1, false); err == nil && rep.rcode == 0 && len(rep.a) > 0 {
				r.a = rep.a
				r.ok = true
			}
			if rep, err := client.query(domain, 28, false); err == nil && rep.rcode == 0 && len(rep.aaaa) > 0 {
				r.aaaa = rep.aaaa
				r.ok = true
			}
			results[i] = r
		}(i, c)
	}
	wg.Wait()
	seenA := map[string]bool{}
	seenAAAA := map[string]bool{}
	var perControl [][]string
	for _, r := range results {
		if !r.ok {
			continue
		}
		perControl = append(perControl, append(append([]string{}, r.a...), r.aaaa...))
		for _, ip := range r.a {
			if !seenA[ip] {
				seenA[ip] = true
				cs.a = append(cs.a, ip)
			}
		}
		for _, ip := range r.aaaa {
			if !seenAAAA[ip] {
				seenAAAA[ip] = true
				cs.aaaa = append(cs.aaaa, ip)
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
	// An answer matches if it equals any control A or AAAA address
	// (v3 only compared against control A, so AAAA answers never matched).
	controlIPs := append(append([]string{}, control.a...), control.aaaa...)
	for _, ip := range append(append([]string{}, rep.a...), rep.aaaa...) {
		for _, cip := range controlIPs {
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
// queryDNS asks one resolver for a domain and returns the A-record IPs.
// One retry on timeout (item 8); the query rides a dnsClient socket.
func queryDNS(resolverIP, domain string, timeout time.Duration) (ips []string, rcode, answers int, err error) {
	c, err := newDNSClient(resolverIP, timeout)
	if err != nil {
		return nil, 0, 0, err
	}
	defer c.close()
	rep, err := c.query(domain, 1, false)
	if err != nil {
		return nil, 0, 0, err
	}
	return rep.a, rep.rcode, rep.answers, nil
}

// checkDNS sends a DNS query (UDP, port 53) to ip and waits for an answer.
// A resolver that answers is "open" — it can resolve names for us.
// One retry on timeout (item 8) via the shared dnsClient socket.
func checkDNS(ip, domain string, timeout time.Duration) Result {
	start := time.Now()
	c, err := newDNSClient(ip, timeout)
	if err != nil {
		return Result{IP: ip, Port: 53, Open: false, LatencyMs: time.Since(start).Milliseconds(), Mode: "dns"}
	}
	defer c.close()
	rep, err := c.query(domain, 1, false)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return Result{IP: ip, Port: 53, Open: false, LatencyMs: lat, Mode: "dns"}
	}
	// A resolver is really "working" only if it answers with NOERROR
	// and at least one answer. A REFUSED reply means we reached a DNS
	// server, but it will not resolve for us — so it is not useful.
	detail := fmt.Sprintf("rcode=%s answers=%d", dnsRcodeName(rep.rcode), rep.answers)
	if rep.rcode == 0 && rep.answers > 0 {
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
		// v3 called every failure "timeout"; a refused port is "closed"
		// (instant), a real timeout is "timeout" (item 20).
		return Result{IP: ip, Port: 443, Open: false, LatencyMs: lat, Mode: "sni", Detail: "sni=" + sni, Verdict: dialVerdict(err)}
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
	// One UDP socket for the whole deep check (item 19): A + AAAA +
	// wildcard probe all ride on it instead of opening a socket each.
	client, err := newDNSClient(ip, dc.timeout)
	if err != nil {
		base.LatencyMs = time.Since(start).Milliseconds()
		base.Verdict = "timeout"
		base.Detail = "cannot dial UDP/53"
		return base
	}
	defer client.close()
	var allAnswers []string
	var dnssec, edns bool
	var firstReply dnsReply
	var replyOK bool
	for _, qt := range dc.qtypes {
		// DO-bit first, plain fallback (item 9).
		rep, err := client.queryEDNS(dc.domain, qt)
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
	wrep, werr := client.query(randomLabel()+"."+dc.domain, 1, false)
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

// dohHostForIP returns the DoH hostname for a resolver IP — the name
// its DoH endpoint expects as SNI and Host. v3 hardcoded "dns.google"
// for every resolver: it happens to work for Google, Cloudflare and
// Quad9, but it is wrong in principle (and some frontends reject a
// mismatched Host). Unknown IPs fall back to dns.google.
func dohHostForIP(ip string) string {
	switch ip {
	case "8.8.8.8", "8.8.4.4":
		return "dns.google"
	case "1.1.1.1", "1.0.0.1":
		return "cloudflare-dns.com"
	case "9.9.9.9", "149.112.112.112":
		return "dns.quad9.net"
	default:
		return "dns.google"
	}
}

// dohPort is the TCP port DoH dials (443 in production). Tests override
// it to point at a local mock DoH server.
var dohPort = "443"

// dohDial opens one TLS connection to ip:dohPort for DoH with the given host.
func dohDial(ip, host string, timeout time.Duration) (*tls.Conn, error) {
	cfg := &tls.Config{ServerName: host, InsecureSkipVerify: true}
	return tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", net.JoinHostPort(ip, dohPort), cfg)
}

// dohQuery sends one DoH GET (/dns-query?dns=<base64url>) over an open
// TLS connection and parses the DNS message in the reply. The caller
// owns the connection and may reuse it for the next qtype (HTTP/1.1
// keep-alive); readHTTPBody reads exactly one response, so the next
// query starts cleanly on the same connection.
func dohQuery(conn net.Conn, host, domain string, qtype uint16, timeout time.Duration) (dnsReply, error) {
	conn.SetDeadline(time.Now().Add(timeout))
	q := buildDNSQueryType(domain, qtype, true)
	enc := base64.RawURLEncoding.EncodeToString(q)
	req := "GET /dns-query?dns=" + enc + " HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Accept: application/dns-message\r\n" +
		"User-Agent: outage-scanner\r\n\r\n"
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

// qtypeReply pairs one DoH reply with the qtype that produced it
// (a session may return fewer replies than qtypes if some failed).
type qtypeReply struct {
	qtype uint16
	rep   dnsReply
}

// dohSession runs all qtypes for one resolver over a single TLS
// connection (item 15: v3 opened a fresh TLS handshake per qtype).
// If the server closed the connection between queries (a network error,
// not an HTTP error), it re-dials once and retries that query.
// Returns the replies in qtype order plus the first error (nil if at
// least one query succeeded — callers use the replies they got).
func dohSession(ip, host, domain string, qtypes []uint16, timeout time.Duration) ([]qtypeReply, error) {
	conn, err := dohDial(ip, host, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var reps []qtypeReply
	var firstErr error
	for _, qt := range qtypes {
		rep, err := dohQuery(conn, host, domain, qt, timeout)
		if err != nil && !strings.Contains(err.Error(), "DoH HTTP status") {
			// Network error mid-session: the server may have closed
			// the connection. Re-dial once and retry this query.
			conn.Close()
			if conn2, err2 := dohDial(ip, host, timeout); err2 == nil {
				conn = conn2
				rep, err = dohQuery(conn, host, domain, qt, timeout)
			}
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		reps = append(reps, qtypeReply{qtype: qt, rep: rep})
	}
	if len(reps) == 0 {
		return nil, firstErr
	}
	return reps, nil
}

// checkDoH tests DNS-over-HTTPS on ip:443: GET /dns-query?dns=<base64url>
// with Accept: application/dns-message. A real DNS answer must come back.
// It tries the resolver's own DoH hostname first; if that yields no
// answer at all (e.g. Quad9's dns.quad9.net rejects HTTP/1.1 GET with
// 505), it falls back to dns.google, which the public DoH frontends
// accept. The real error is kept in the Detail so a failure is
// diagnosable instead of just "closed".
func checkDoH(ip, domain string, qtypes []uint16, control controlSet, timeout time.Duration) Result {
	return checkDoHHost(ip, dohHostForIP(ip), domain, qtypes, control, timeout)
}

// checkDoHHost is checkDoH with an explicit first hostname (tests use it
// to exercise the fallback without dialling a real resolver IP).
func checkDoHHost(ip, host, domain string, qtypes []uint16, control controlSet, timeout time.Duration) Result {
	start := time.Now()
	base := Result{IP: ip, Port: 443, Mode: "doh"}
	reps, err := dohSession(ip, host, domain, qtypes, timeout)
	if len(reps) == 0 && host != "dns.google" {
		if reps2, err2 := dohSession(ip, "dns.google", domain, qtypes, timeout); len(reps2) > 0 {
			reps, err = reps2, nil
			host = "dns.google (fallback)"
		} else if err == nil {
			err = err2
		}
	}
	var firstReply dnsReply
	var allAnswers []string
	var replyOK bool
	for _, qr := range reps {
		replyOK = true
		if qr.qtype == 1 {
			firstReply = qr.rep
		}
		allAnswers = append(allAnswers, qr.rep.a...)
		allAnswers = append(allAnswers, qr.rep.aaaa...)
	}
	base.LatencyMs = time.Since(start).Milliseconds()
	base.Answers = dedupStrings(allAnswers)
	if !replyOK {
		base.Verdict = dialVerdict(err) // refused = "closed", not "timeout"
		base.Detail = "no DoH answer on 443"
		if err != nil {
			base.Detail += ": " + err.Error()
		}
		return base
	}
	verdict, open := dnsVerdict(firstReply, true, control, false)
	if !open && len(allAnswers) > 0 {
		merged := dnsReply{rcode: 0, answers: len(allAnswers), a: allAnswers}
		verdict, open = dnsVerdict(merged, true, control, false)
	}
	base.Open = open
	base.Verdict = verdict
	base.Detail = fmt.Sprintf("domain=%s answers=%d verdict=%s host=%s", domain, len(allAnswers), verdict, host)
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
	// Status line is "HTTP/1.1 200 OK". (Do NOT use fmt.Sscanf with
	// "%*s" here: Go's Scanf has no assignment suppression, so it
	// errors and leaves status 0 — which made every DoH query fail
	// with "DoH HTTP status 0" in v3, for every resolver.)
	if fields := strings.Fields(statusLine); len(fields) >= 2 {
		status, _ = strconv.Atoi(fields[1])
	}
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

// buildQUICClientHello builds a minimal TLS 1.3 ClientHello for the
// QUIC CRYPTO frame: SNI + ALPN h3 + x25519 key share.
func buildQUICClientHello(sni string) []byte {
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
	return hello
}

// ---------------------------------------------------------------------------
// QUIC v1 Initial packet protection (RFC 9000 §5.2, §5.3, §5.4).
// v3 sent the Initial UNENCRYPTED, which real servers drop silently — so
// the probe always reported no-response. v4 encrypts it properly with
// HKDF-SHA256 + AES-128-GCM + header protection, stdlib only.
// ---------------------------------------------------------------------------

// quicInitialSalt is the fixed RFC 9000 §5.2 salt for QUIC version 1.
var quicInitialSalt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a, 0x1e, 0x88}

// hkdfExtract is HKDF-Extract (RFC 5869): PRK = HMAC(salt, IKM).
func hkdfExtract(salt, ikm []byte) []byte {
	if salt == nil {
		salt = make([]byte, 32)
	}
	h := hmac.New(sha256.New, salt)
	h.Write(ikm)
	return h.Sum(nil)
}

// hkdfExpand is HKDF-Expand (RFC 5869).
func hkdfExpand(prk, info []byte, length int) []byte {
	var out, t []byte
	for i := byte(1); len(out) < length; i++ {
		h := hmac.New(sha256.New, prk)
		h.Write(t)
		h.Write(info)
		h.Write([]byte{i})
		t = h.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

// hkdfExpandLabel is HKDF-Expand-Label (RFC 8446 §7.1): the label is
// prefixed with "tls13 " and length-prefixed with the context.
func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	full := "tls13 " + label
	var info []byte
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdfExpand(secret, info, length)
}

// quicKeys holds one direction's Initial packet keys.
type quicKeys struct {
	key []byte // AES-128-GCM key
	iv  []byte // 12-byte nonce base
	hp  []byte // header protection key
}

// quicDirectionKeys derives the Initial keys for one direction
// ("client in" or "server in") from the initial secret.
func quicDirectionKeys(initialSecret []byte, label string) quicKeys {
	secret := hkdfExpandLabel(initialSecret, label, nil, 32)
	return quicKeys{
		key: hkdfExpandLabel(secret, "quic key", nil, 16),
		iv:  hkdfExpandLabel(secret, "quic iv", nil, 12),
		hp:  hkdfExpandLabel(secret, "quic hp", nil, 16),
	}
}

// quicInitialSecret derives the initial secret from the destination
// connection ID (RFC 9000 §5.2).
func quicInitialSecret(dcid []byte) []byte {
	return hkdfExtract(quicInitialSalt, dcid)
}

// quicReadVarint reads one QUIC variable-length integer (RFC 9000 §16).
// Returns the value and how many bytes it used (0 = invalid).
func quicReadVarint(b []byte) (int, int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch b[0] >> 6 {
	case 0:
		return int(b[0] & 0x3F), 1
	case 1:
		if len(b) < 2 {
			return 0, 0
		}
		return int(binary.BigEndian.Uint16(b[:2]) & 0x3FFF), 2
	case 2:
		if len(b) < 4 {
			return 0, 0
		}
		return int(binary.BigEndian.Uint32(b[:4]) & 0x3FFFFFFF), 4
	default:
		if len(b) < 8 {
			return 0, 0
		}
		v := binary.BigEndian.Uint64(b[:8]) & 0x3FFFFFFFFFFFFFFF
		if v > 1<<62-1 {
			return 0, 0
		}
		return int(v), 8
	}
}

// buildQUICInitial builds a real RFC 9000 QUIC v1 Initial packet for the
// given SNI: a minimal TLS 1.3 ClientHello in a CRYPTO frame, AEAD-
// encrypted with the client initial keys, header-protected, padded to
// 1200 bytes. Returns the datagram and the DCID (the server derives its
// reply keys from that DCID, so the caller needs it to verify the reply).
func buildQUICInitial(sni string) ([]byte, []byte) {
	hello := buildQUICClientHello(sni)

	// CRYPTO frame: type 0x06, offset varint, length varint, data.
	var payload []byte
	payload = append(payload, 0x06)
	payload = append(payload, quicVarint(0)...)
	payload = append(payload, quicVarint(len(hello))...)
	payload = append(payload, hello...)

	var dcid [8]byte
	rand.Read(dcid[:])
	keys := quicDirectionKeys(quicInitialSecret(dcid[:]), "client in")

	// Plaintext target: a 1200-byte datagram. Header before the Length
	// field is 16 bytes; the Length varint is 2 bytes at this size;
	// the packet number is 1 byte; the AEAD tag is 16 bytes.
	const total = 1200
	const pnLen = 1
	plainLen := total - 16 - 2 - pnLen - 16
	if len(payload) < plainLen {
		payload = append(payload, make([]byte, plainLen-len(payload))...) // PADDING
	}
	// Length = packet number + encrypted payload (plaintext + tag).
	lengthVal := pnLen + len(payload) + 16

	// Header (AAD = this header, before header protection).
	var hdr []byte
	hdr = append(hdr, 0xC0) // long header + Initial, pn length 1
	hdr = append(hdr, 0x00, 0x00, 0x00, 0x01)
	hdr = append(hdr, 0x08)
	hdr = append(hdr, dcid[:]...)
	hdr = append(hdr, 0x00) // SCID length 0
	hdr = append(hdr, 0x00) // token length 0
	hdr = append(hdr, quicVarint(lengthVal)...)
	hdr = append(hdr, 0x00) // packet number 0
	aad := append([]byte(nil), hdr...)

	// AEAD encrypt (nonce = IV, packet number is 0).
	block, err := aes.NewCipher(keys.key)
	if err != nil {
		return nil, nil
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil
	}
	var nonce [12]byte
	copy(nonce[:], keys.iv)
	sealed := gcm.Seal(nil, nonce[:], payload, aad)

	// Header protection: mask = AES-ECB(hp, first 16 bytes of ciphertext).
	hpBlock, err := aes.NewCipher(keys.hp)
	if err != nil {
		return nil, nil
	}
	mask := make([]byte, 16)
	hpBlock.Encrypt(mask, sealed[:16])
	hdr[0] ^= mask[0] & 0x0F
	hdr[len(hdr)-1] ^= mask[1] // packet number byte

	pkt := append(append([]byte(nil), hdr...), sealed...)
	return pkt, dcid[:]
}

// quicDecryptInitial tries to decrypt a QUIC Initial packet with the
// given direction's keys. Returns the plaintext payload and true if the
// packet is a genuine Initial (header protection removed, AEAD valid).
func quicDecryptInitial(pkt []byte, keys quicKeys) ([]byte, bool) {
	if len(pkt) < 20 || pkt[0]&0xF0 != 0xC0 {
		return nil, false
	}
	if binary.BigEndian.Uint32(pkt[1:5]) != 1 {
		return nil, false // not QUIC v1
	}
	// Walk the header to the packet number.
	off := 5
	if off >= len(pkt) {
		return nil, false
	}
	dcidLen := int(pkt[off])
	off++
	off += dcidLen
	if off >= len(pkt) {
		return nil, false
	}
	scidLen := int(pkt[off])
	off++
	off += scidLen
	if off >= len(pkt) {
		return nil, false
	}
	tokLen, n := quicReadVarint(pkt[off:])
	if n == 0 {
		return nil, false
	}
	off += n + tokLen
	if _, n := quicReadVarint(pkt[off:]); n == 0 {
		return nil, false
	} else {
		off += n
	}
	pnOff := off
	hpBlock, err := aes.NewCipher(keys.hp)
	if err != nil {
		return nil, false
	}
	// The packet-number length is hidden by header protection, so try
	// each length: unmask the first byte and check its low 2 bits.
	for pnLen := 1; pnLen <= 4; pnLen++ {
		if pnOff+pnLen+16 > len(pkt) {
			continue
		}
		mask := make([]byte, 16)
		hpBlock.Encrypt(mask, pkt[pnOff+pnLen:pnOff+pnLen+16])
		first := pkt[0] ^ (mask[0] & 0x0F)
		if int(first&0x03)+1 != pnLen {
			continue
		}
		pn := make([]byte, pnLen)
		for i := 0; i < pnLen; i++ {
			pn[i] = pkt[pnOff+i] ^ mask[1+i]
		}
		// AAD = header with protection removed.
		aad := append([]byte(nil), pkt[:pnOff]...)
		aad[0] = first
		aad = append(aad, pn...)
		var nonce [12]byte
		copy(nonce[:], keys.iv)
		for i := 0; i < pnLen; i++ {
			nonce[12-pnLen+i] ^= pn[i]
		}
		block, err := aes.NewCipher(keys.key)
		if err != nil {
			return nil, false
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, false
		}
		plain, err := gcm.Open(nil, nonce[:], pkt[pnOff+pnLen:], aad)
		if err == nil {
			return plain, true
		}
		return nil, false // length matched but AEAD failed: not a valid Initial
	}
	return nil, false
}

// decryptQUICServerInitial reports whether pkt is a genuine server
// Initial (decrypts with the server initial keys derived from our DCID).
func decryptQUICServerInitial(pkt []byte, serverKeys quicKeys) bool {
	_, ok := quicDecryptInitial(pkt, serverKeys)
	return ok
}

// quicReplyKind classifies one UDP reply to our Initial:
// "verified" (a server Initial that decrypts), "version-negotiation"
// (the server wants another version — still a live QUIC stack),
// "quic" (a long-header QUIC v1 packet we could not decrypt, e.g. a
// Retry), or "" (not QUIC at all).
func quicReplyKind(pkt []byte, serverKeys quicKeys) string {
	if len(pkt) < 5 || pkt[0]&0x80 == 0 {
		return "" // not a QUIC long-header packet
	}
	version := binary.BigEndian.Uint32(pkt[1:5])
	if version == 0 {
		return "version-negotiation"
	}
	if version != 1 {
		return ""
	}
	if decryptQUICServerInitial(pkt, serverKeys) {
		return "verified"
	}
	return "quic"
}

// checkQUIC sends a real RFC 9000 QUIC Initial to ip:443/UDP and waits
// for a reply. A server Initial that decrypts with the server initial
// keys is a verified QUIC stack; a Version Negotiation or any other
// long-header QUIC packet also counts. One retry on timeout (UDP loss).
func checkQUIC(ip, sni string, timeout time.Duration) Result {
	start := time.Now()
	base := Result{IP: ip, Port: 443, Mode: "quic"}
	pkt, dcid := buildQUICInitial(sni)
	if pkt == nil {
		base.LatencyMs = time.Since(start).Milliseconds()
		base.Verdict = "no-response"
		base.Detail = "cannot build QUIC Initial"
		return base
	}
	serverKeys := quicDirectionKeys(quicInitialSecret(dcid), "server in")
	conn, err := net.DialTimeout("udp", net.JoinHostPort(ip, "443"), timeout)
	if err != nil {
		base.LatencyMs = time.Since(start).Milliseconds()
		base.Verdict = "no-response"
		base.Detail = "cannot send QUIC Initial"
		return base
	}
	defer conn.Close()
	buf := make([]byte, 2048)
	for attempt := 0; attempt < 2; attempt++ {
		conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(pkt); err != nil {
			break
		}
		n, err := conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && attempt == 0 {
				continue // one retry: the Initial (or the reply) may be lost
			}
			break
		}
		base.LatencyMs = time.Since(start).Milliseconds()
		switch kind := quicReplyKind(buf[:n], serverKeys); kind {
		case "verified":
			base.Open = true
			base.Verdict = "quic-response"
			base.Detail = fmt.Sprintf("quic Initial verified (%d bytes)", n)
		case "version-negotiation":
			base.Open = true
			base.Verdict = "quic-response"
			base.Detail = "quic version negotiation"
		case "quic":
			base.Open = true
			base.Verdict = "quic-response"
			base.Detail = fmt.Sprintf("quic reply %d bytes", n)
		default:
			base.Verdict = "no-response"
			base.Detail = fmt.Sprintf("udp reply %d bytes, not QUIC", n)
		}
		return base
	}
	base.LatencyMs = time.Since(start).Milliseconds()
	base.Verdict = "no-response"
	base.Detail = "no UDP reply to QUIC Initial"
	return base
}

// resolveSiteIPs resolves a domain the way site mode does (system DNS
// + 8.8.8.8) and returns ip -> source. Empty map = nothing resolved.
func resolveSiteIPs(domain string, timeout time.Duration) map[string]string {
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
	return ips
}

// checkSite tests one domain: resolve it (system DNS + 8.8.8.8), then
// TCP-connect to each resolved IP on 443 and do a TLS handshake with
// the domain as SNI. Returns one Result per resolved IP (or one DOWN
// result if nothing resolves).
// checkSite tests one domain: resolve it (system DNS + 8.8.8.8), then
// connect to each resolved IP on 443 and do a TLS handshake with the
// domain as SNI, then a real HTTP GET (item 10: v3 stopped at the
// handshake, which does not prove the page loads). One TCP dial per IP
// (item 16: v3 dialled twice — plain TCP, then a fresh TLS dial).
// Returns one Result per resolved IP (or one DOWN result if nothing resolves).
func checkSite(domain string, timeout time.Duration) []Result {
	ips := resolveSiteIPs(domain, timeout)
	if len(ips) == 0 {
		return []Result{{IP: domain, Port: 443, Open: false, LatencyMs: 0, Mode: "site", Detail: "no DNS answer (system + 8.8.8.8)"}}
	}
	var out []Result
	for ip, via := range ips {
		start := time.Now()
		detail := "domain=" + domain + " via=" + via
		rawConn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "443"), timeout)
		if err != nil {
			out = append(out, Result{IP: ip, Port: 443, Open: false, LatencyMs: time.Since(start).Milliseconds(), Mode: "site", Detail: detail})
			continue
		}
		rawConn.SetDeadline(time.Now().Add(timeout))
		tconn := tls.Client(rawConn, &tls.Config{ServerName: domain, InsecureSkipVerify: true})
		if err := tconn.Handshake(); err != nil {
			rawConn.Close()
			out = append(out, Result{IP: ip, Port: 443, Open: false, LatencyMs: time.Since(start).Milliseconds(), Mode: "site", Detail: detail + " tls-failed"})
			continue
		}
		if certs := tconn.ConnectionState().PeerCertificates; len(certs) > 0 {
			detail += " cert=" + certs[0].Subject.CommonName
		}
		// Real HTTP GET: ask for / and read the status line. Any HTTP
		// response proves the page loads; no response means it does not.
		httpStatus := ""
		req := "GET / HTTP/1.1\r\nHost: " + domain + "\r\nUser-Agent: outage-scanner\r\nConnection: close\r\n\r\n"
		if _, err := tconn.Write([]byte(req)); err == nil {
			if line, err := bufio.NewReader(tconn).ReadString('\n'); err == nil {
				if fields := strings.Fields(line); len(fields) >= 2 {
					httpStatus = fields[1]
				}
			}
		}
		lat := time.Since(start).Milliseconds()
		tconn.Close()
		if httpStatus != "" {
			detail += " http=" + httpStatus
			out = append(out, Result{IP: ip, Port: 443, Open: true, LatencyMs: lat, Mode: "site", Detail: detail})
		} else {
			out = append(out, Result{IP: ip, Port: 443, Open: false, LatencyMs: lat, Mode: "site", Detail: detail + " http-failed"})
		}
	}
	return out
}

// checkSiteQUIC is the QUIC twin of checkSite (used by -sites with
// -quic): resolve the domain, then send a real QUIC Initial to each
// resolved IP on 443/UDP with the domain as SNI. v3 ignored -quic in
// site mode and silently ran the TCP+TLS check instead.
func checkSiteQUIC(domain string, timeout time.Duration) []Result {
	ips := resolveSiteIPs(domain, timeout)
	if len(ips) == 0 {
		return []Result{{IP: domain, Port: 443, Open: false, LatencyMs: 0, Mode: "site-quic", Detail: "no DNS answer (system + 8.8.8.8)"}}
	}
	var out []Result
	for ip, via := range ips {
		r := checkQUIC(ip, domain, timeout)
		r.Mode = "site-quic"
		r.Detail = "domain=" + domain + " via=" + via + " " + r.Detail
		out = append(out, r)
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
func runSubdomainScan(base string, prefixes []string, cfg scanConfig) ([]Result, []Result, int) {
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
	// The sender is the rate limiter: one host per tick, if -rate is set.
	tick, stopTick := rateTicker(cfg)
	go func() {
		defer stopTick()
		for _, h := range hosts {
			if tick != nil {
				<-tick
			}
			jobsCh <- h
		}
		close(jobsCh)
	}()
	go func() {
		wg.Wait()
		close(resultsCh)
	}()
	var open, all []Result
	total := 0
	for res := range resultsCh {
		for _, r := range res {
			total++
			all = append(all, r)
			if r.Open {
				open = append(open, r)
				fmt.Printf("OPEN  %s:%d  %dms  [%s] %s\n", r.IP, r.Port, r.LatencyMs, r.Mode, r.Detail)
			}
		}
	}
	return open, all, total
}

// runReverse resolves every domain (control + system DNS) and groups the
// domains by resolved IP. An IP that hosts many domains is an SNI
// fronting candidate. Prints a table and saves it to <out>-reverse.txt.
func runReverse(domains []string, cfg scanConfig) {
	byIP := map[string][]string{}
	byIPVia := map[string]string{}
	tick, stopTick := rateTicker(cfg)
	defer stopTick()
	for _, d := range domains {
		if tick != nil {
			<-tick
		}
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

// installedDataDir is where the installer puts the data files
// (/usr/local/share/outage-scanner/data). A package var so tests
// can point it at a temp dir.
var installedDataDir = "/usr/local/share/outage-scanner/data"

func dirExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

// resolveDataDir picks the data folder: an explicit -data wins; then
// ./data next to where the program runs; then the installed location;
// otherwise fall back to "data" (and the first file read will say
// plainly where it looked and how to fix it).
func resolveDataDir(explicit string, wasSet bool) string {
	if wasSet {
		return explicit
	}
	if dirExists("data") {
		return "data"
	}
	if dirExists(installedDataDir) {
		return installedDataDir
	}
	return "data"
}

// dataErrText explains a missing data file in plain Persian: which
// file was not found, and the two fixes (run from the data folder,
// or pass -data with the folder).
func dataErrText(path string, err error) string {
	return fmt.Sprintf("فایل %s پیدا نشد (%v) — پوشه‌ی دیتا را پیدا نکردم؛ از پوشه‌ی دیتا اجرا کن یا با -data مسیرش را بده", path, err)
}

// toLatinDigits turns Persian and Arabic-Indic digits into ASCII
// digits, so typing ۳ works the same as typing 3.
func toLatinDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= '۰' && r <= '۹':
			b.WriteRune('0' + (r - '۰'))
		case r >= '٠' && r <= '٩':
			b.WriteRune('0' + (r - '٠'))
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// toPersianDigits turns ASCII digits into Persian digits, for
// prompts shown to the user (e.g. انتخاب [۰-۷]).
func toPersianDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune('۰' + (r - '0'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// faNum renders n with Persian digits.
func faNum(n int) string {
	return toPersianDigits(strconv.Itoa(n))
}

// dataPath joins the data dir and a file name.
func dataPath(dir, name string) string {
	return filepath.Join(dir, name)
}

// ---------------------------------------------------------------------------
// Interactive menu (runs when the binary is started with no flags)
// ---------------------------------------------------------------------------

// isTerminalFile reports whether f is a character device (a real
// terminal), as opposed to a pipe or a regular file.
func isTerminalFile(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// stdinIsTerminal reports whether stdin is a real terminal (an SSH
// session), as opposed to a pipe or a file. The menu only starts
// automatically when it is — typing the bare binary name in SSH.
func stdinIsTerminal() bool {
	return isTerminalFile(os.Stdin)
}

// parseMenuChoice parses one menu answer: 0 = exit/back, 1..max = an
// item. The second value is false for anything that is not a number
// in range (so the menu can ask again instead of crashing).
func parseMenuChoice(s string, max int) (int, bool) {
	n, err := strconv.Atoi(toLatinDigits(strings.TrimSpace(s)))
	if err != nil || n < 0 || n > max {
		return 0, false
	}
	return n, true
}

// parseMenuInt parses a number with a default and bounds: an empty
// answer means "keep the default" (press Enter), anything else must
// be a number inside [min, max].
func parseMenuInt(s string, def, min, max int) (int, bool) {
	s = toLatinDigits(strings.TrimSpace(s))
	if s == "" {
		return def, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < min || n > max {
		return 0, false
	}
	return n, true
}

type menuState struct {
	reader   *bufio.Reader
	dataDir  string
	cfg      scanConfig // output prefix, tag, CSV, rate, workers, timeout
	computer bool       // running on a personal computer (small scans only)
	inIran   bool       // server location (only meaningful when !computer)
	eof      bool       // stdin closed — stop the menu
}

func (m *menuState) readLine() string {
	line, err := m.reader.ReadString('\n')
	if err != nil {
		m.eof = true
	}
	return strings.TrimSpace(line)
}

// askChoice prints a numbered list and returns the chosen number.
// 0 means exit/back (typing 0, Enter on an empty line, or EOF).
func (m *menuState) askChoice(title string, options []string) int {
	fmt.Println()
	fmt.Println(title)
	for i, o := range options {
		fmt.Printf("  %d) %s\n", i+1, o)
	}
	fmt.Println("  0) بازگشت")
	for {
		fmt.Printf("انتخاب [%s-%s]: ", faNum(0), faNum(len(options)))
		s := m.readLine()
		if m.eof || s == "" {
			return 0
		}
		if n, ok := parseMenuChoice(s, len(options)); ok {
			return n
		}
		fmt.Printf("عدد %s تا %s را بنویس.\n", faNum(0), faNum(len(options)))
	}
}

func (m *menuState) askInt(prompt string, def, min, max int) int {
	for {
		fmt.Printf("%s [%d]: ", prompt, def)
		s := m.readLine()
		if m.eof {
			return def
		}
		if n, ok := parseMenuInt(s, def, min, max); ok {
			return n
		}
		fmt.Printf("عدد %s تا %s را بنویس (یا اینتر برای %s).\n", faNum(min), faNum(max), faNum(def))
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

// askBool asks a yes/no question with a default (Enter keeps it).
func (m *menuState) askBool(prompt string, def bool) bool {
	defWord := "خیر"
	if def {
		defWord = "بله"
	}
	fmt.Printf("%s (بله/خیر، پیش‌فرض: %s): ", prompt, defWord)
	s := strings.ToLower(m.readLine())
	if m.eof || s == "" {
		return def
	}
	switch s {
	case "y", "yes", "بله", "ب", "آره":
		return true
	case "n", "no", "خیر", "خ", "نه":
		return false
	default:
		return def
	}
}

func (m *menuState) confirm(prompt string) bool {
	return m.askBool(prompt, false)
}

func runMenu(dataDir string) {
	m := &menuState{reader: bufio.NewReader(os.Stdin), dataDir: dataDir}
	// Ctrl+C exits the menu cleanly instead of dying mid-scan.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Println("\nخداحافظ.")
		os.Exit(0)
	}()
	defer signal.Stop(sigCh)

	fmt.Println("==================================================")
	fmt.Println("  outage-scanner v4 — اسکنر قطعی اینترنت")
	fmt.Println("  توی قطعی اینترنت چی هنوز کار می‌کند؟")
	fmt.Println("  IP، DNS، SNI و سایت.")
	fmt.Println("  همه‌ی اسکن‌ها از همین منو انجام می‌شود.")
	fmt.Println("==================================================")
	fmt.Println("هشدار: فقط رنج‌هایی را اسکن کن که اجازه‌ی تستشان را داری.")

	// --- Q1: where is this running? ---
	loc := m.askChoice("این برنامه کجا اجرا می‌شود؟", []string{
		"روی سرور",
		"روی کامپیوتر خودم",
	})
	if loc == 0 {
		fmt.Println("خداحافظ.")
		return
	}
	m.computer = loc == 2
	if m.computer {
		fmt.Println()
		fmt.Println("روی کامپیوتر: فقط اسکن‌های کوچک و سریع.")
		fmt.Println("اسکن بزرگ مال سرور است.")
	} else {
		// --- Q2: server in Iran or abroad? ---
		where := m.askChoice("سرور کجاست؟", []string{
			"ایران — از ایران به بیرون نگاه می‌کنیم",
			"خارج — از بیرون به IPهای ایران نگاه می‌کنیم",
		})
		if where == 0 {
			fmt.Println("خداحافظ.")
			return
		}
		m.inIran = where == 1
		fmt.Println()
		if m.inIran {
			fmt.Println("نما: از داخل ایران به بیرون — کدام سایت‌ها، ریزالورها")
			fmt.Println("و SNIهای خارجی از ایران در دسترس‌اند.")
		} else {
			fmt.Println("نما: از بیرون به ایران — رنج‌های ایران را اسکن می‌کنیم،")
			fmt.Println("ریزالورهای ایران را از بیرون تست می‌کنیم، و SNI را روی IPهای ایران تست می‌کنیم.")
		}
	}

	workers := 100
	if m.computer {
		workers = 20
	}
	m.cfg = scanConfig{workers: workers, timeout: 2 * time.Second, out: "results", dataDir: dataDir}

	// --- scan menu loop ---
	for {
		choice := m.askChoice("چه کاری انجام بدهم؟", []string{
			"بررسی سریع — سایت‌ها + چند ریزالور",
			"تست DNS — بررسی عمیق ریزالورها (DoT و DoH هم همین‌جا پرسیده می‌شود)",
			"بررسی سایت‌ها — TCP و TLS و HTTP GET (QUIC هم می‌شود)",
			"اسکن SNI — یک SNI یا یک لیست، روی IPهای هدف",
			"اسکن TCP — رنج‌های ایران (نمونه‌ای) یا CIDR دلخواه",
			"تست QUIC — پروب UDP/443 روی IPهای هدف",
			"تنظیمات — فایل خروجی، برچسب، CSV، سرعت، ورکر، تایم‌اوت",
			"ابزارهای بیشتر — اسکن‌های پیشرفته",
		})
		if choice == 0 {
			fmt.Println("خداحافظ.")
			return
		}
		if m.eof {
			return
		}
		switch choice {
		case 1:
			m.menuQuickCheck()
		case 2:
			m.menuResolverSweep()
		case 3:
			m.menuSiteCheck()
		case 4:
			m.menuSNIScan()
		case 5:
			m.menuTCPScan()
		case 6:
			m.menuQUIC()
		case 7:
			m.menuSettings()
		case 8:
			m.menuMoreTools()
		}
		if m.eof {
			return
		}
		// finish() already printed the short summary (تمام شد: N بررسی،
		// M باز) and where the files were saved — loop back to the menu.
	}
}

// menuMoreTools: the advanced tools, in a submenu — the main menu
// stays short, and these still reuse the same functions the flags
// call. After a tool finishes, the submenu shows again; 0 goes
// back to the main menu.
func (m *menuState) menuMoreTools() {
	for {
		choice := m.askChoice("ابزارهای بیشتر", []string{
			"IP معکوس — کدام سایت‌ها یک IP مشترک دارند",
			"مقایسه‌ی دو نتیجه — تغییرها بین دو اجرا",
			"چک دوباره‌ی نتایج باز — فقط هدف‌های قبلاً باز",
			"اسکن ساب‌دامین — پیدا کردن SNI برای یک دامنه",
			"اسکن کامل — همه‌ی اسکن‌های اصلی با هم",
			"اسکن لیست IP — TCP، DNS، SNI یا QUIC روی یک فایل",
			"تست DoT / DoH — DNS روی TLS و HTTPS",
		})
		if choice == 0 || m.eof {
			return
		}
		switch choice {
		case 1:
			m.menuReverse()
		case 2:
			m.menuDiff()
		case 3:
			m.menuRecheck()
		case 4:
			m.menuSubdomains()
		case 5:
			m.menuFullSweep()
		case 6:
			m.menuListScan()
		case 7:
			m.menuDotDoh()
		}
		if m.eof {
			return
		}
		// finish() already printed the short summary (تمام شد: N بررسی،
		// M باز) — loop back to the submenu. (menuReverse and
		// menuDiff print their own output instead of calling finish.)
	}
}

// menuQuickCheck: sites + the first 100 resolvers.
func (m *menuState) menuQuickCheck() {
	cfg := m.cfg
	fmt.Println()
	fmt.Println("--- بررسی سریع ---")
	sitesFile := dataPath(m.dataDir, "sites.txt")
	domains, err := loadDomains(sitesFile)
	if err != nil {
		fmt.Println(dataErrText(sitesFile, err))
		return
	}
	fmt.Printf("دارم %d سایت را تست می‌کنم...\n", len(domains))
	open, siteAll, total := runSiteScan(domains, cfg, checkSite)
	fmt.Printf("سایت‌ها: %d بررسی، %d باز.\n", total, len(open))
	all := append([]Result{}, open...)
	allVerdicts := append([]Result{}, siteAll...)
	resTotal := 0

	resFile := dataPath(m.dataDir, "resolvers.txt")
	ips, _, err := loadIPList(resFile)
	if err != nil {
		fmt.Println(dataErrText(resFile, err))
	} else {
		n := 100
		if m.computer {
			n = 20
		}
		if len(ips) < n {
			n = len(ips)
		}
		domain := "google.com"
		fmt.Printf("دارم %d ریزالور اول را با %s تست می‌کنم...\n", n, domain)
		jobs := make([]job, 0, n)
		for _, ip := range ips[:n] {
			jobs = append(jobs, job{ip: ip, port: 53, domain: domain})
		}
		o2, a2, t2 := runJobs(jobs, cfg, dnsChecker(cfg.timeout))
		fmt.Printf("ریزالورها: %d بررسی، %d باز.\n", t2, len(o2))
		all = append(all, o2...)
		allVerdicts = append(allVerdicts, a2...)
		resTotal = t2
	}
	finish(all, allVerdicts, total+resTotal, cfg)
}

// menuResolverSweep: the whole resolvers file, deep hijack check, with
// optional DoT / DoH on the same IPs and a second probe domain.
// It calls runResolverSweep — the same code the -resolvers flag uses.
func (m *menuState) menuResolverSweep() {
	fmt.Println()
	fmt.Println("--- تست DNS (بررسی عمیق) ---")
	fmt.Println("هر ریزالور A و AAAA و یک تست هایجک می‌گیرد و جوابش")
	fmt.Println("با ریزالورهای مطمئن (8.8.8.8 و 1.1.1.1) مقایسه می‌شود.")
	resFile := m.askString("فایل ریزالورها", dataPath(m.dataDir, "resolvers.txt"))
	ips, bad, err := loadIPList(resFile)
	if err != nil {
		fmt.Println(dataErrText(resFile, err))
		return
	}
	if bad > 0 {
		fmt.Printf("هشدار: %d خط خراب رد شد\n", bad)
	}
	fmt.Printf("فایل %d ریزالور دارد. اسکن کامل کمی طول می‌کشد.\n", len(ips))
	if m.computer {
		fmt.Println("روی کامپیوتر توصیه نمی‌شود — از سرور استفاده کن.")
		if !m.confirm("واقعاً همین‌جا اسکن کامل را اجرا کنم؟") {
			return
		}
	}
	domain := m.askString("دامنه‌ی تست (example.com جواب ثابت دارد و برای تشخیص هایجک بهترین است)", "example.com")
	qtypesStr := m.askString("نوع رکوردهای DNS (با کاما جدا کن)", "A,AAAA")
	qtypes, err := parseQtypes(qtypesStr)
	if err != nil {
		fmt.Printf("نوع رکورد خراب است: %v\n", err)
		return
	}
	dot := m.askBool("DoT هم تست شود؟ (DNS روی TLS، پورت 853)", false)
	doh := m.askBool("DoH هم تست شود؟ (DNS روی HTTPS، پورت 443)", false)
	dns2 := m.askString("دامنه‌ی دوم برای تست (خالی = هیچ‌کدام)", "")
	rate := m.askInt("حد سرعت، بررسی در ثانیه (۰ = نامحدود؛ ۲۰۰ مؤدبانه است)", 200, 0, 10000)
	cfg := m.cfg
	cfg.rate = rate
	opts := resolverSweepOptions{
		domain:   domain,
		dns2:     dns2,
		qtypes:   qtypes,
		controls: []string{"8.8.8.8", "1.1.1.1"},
		dot:      dot,
		doh:      doh,
	}
	open, all, total := runResolverSweep(ips, opts, cfg)
	finish(open, all, total, cfg)
}

// menuSiteCheck: test every domain in a sites file — resolve it, then
// TCP+TLS on 443 plus a real HTTP GET (or a QUIC probe with -quic's
// behaviour). Same code the -sites flag uses.
func (m *menuState) menuSiteCheck() {
	fmt.Println()
	fmt.Println("--- بررسی سایت‌ها ---")
	fmt.Println("هر دامنه اول resolve می‌شود، بعد TCP 443 و TLS با")
	fmt.Println("همان دامنه به‌عنوان SNI تست می‌شود و یک HTTP GET واقعی")
	fmt.Println("انجام می‌شود (فقط handshake ثابت نمی‌کند صفحه باز می‌شود).")
	sitesFile := m.askString("فایل سایت‌ها", dataPath(m.dataDir, "sites.txt"))
	domains, err := loadDomains(sitesFile)
	if err != nil {
		fmt.Println(dataErrText(sitesFile, err))
		return
	}
	quic := m.askBool("به‌جای TCP و TLS از QUIC استفاده شود؟ (UDP/443)", false)
	check := checkSite
	mode := "site"
	if quic {
		check = checkSiteQUIC
		mode = "site-quic"
	}
	fmt.Printf("حالت=%s فایل=%s دامنه‌ها=%d ورکر=%d تایم‌اوت=%s\n", mode, sitesFile, len(domains), m.cfg.workers, m.cfg.timeout)
	open, all, total := runSiteScan(domains, m.cfg, check)
	finish(open, all, total, m.cfg)
}

// menuDotDoh: DoT (853) and/or DoH (443) on a list of IPs, with a real
// DNS query and the same control verdicts as the sweep.
// Same code the -dot / -doh flags use.
func (m *menuState) menuDotDoh() {
	fmt.Println()
	fmt.Println("--- تست DoT و DoH ---")
	fmt.Println("پرس‌وجوی واقعی DNS روی TLS (پورت 853) و روی HTTPS")
	fmt.Println("(پورت 443)، با رأی در برابر ریزالورهای مطمئن.")
	listFile := m.askString("فایل لیست IP", dataPath(m.dataDir, "resolvers.txt"))
	ips, bad, err := loadIPList(listFile)
	if err != nil {
		fmt.Println(dataErrText(listFile, err))
		return
	}
	if bad > 0 {
		fmt.Printf("هشدار: %d خط خراب رد شد\n", bad)
	}
	domain := m.askString("دامنه‌ی تست", "example.com")
	qtypesStr := m.askString("نوع رکوردهای DNS (با کاما جدا کن)", "A,AAAA")
	qtypes, err := parseQtypes(qtypesStr)
	if err != nil {
		fmt.Printf("نوع رکورد خراب است: %v\n", err)
		return
	}
	dot := m.askBool("DoT تست شود؟ (پورت 853)", true)
	doh := m.askBool("DoH تست شود؟ (پورت 443)", true)
	if !dot && !doh {
		fmt.Println("چیزی برای تست نیست — DoT یا DoH (یا هر دو) را انتخاب کن.")
		return
	}
	control := resolveControl(domain, []string{"8.8.8.8", "1.1.1.1"}, m.cfg.timeout)
	var open, all []Result
	total := 0
	if dot {
		fmt.Printf("حالت=DoT لیست=%s تعداد IP=%d دامنه=%s ورکر=%d تایم‌اوت=%s\n", listFile, len(ips), domain, m.cfg.workers, m.cfg.timeout)
		o, a := runOneDotDoh(ips, domain, m.cfg, 853, func(j job) Result { return checkDoT(j.ip, domain, qtypes, control, m.cfg.timeout) })
		open = append(open, o...)
		all = append(all, a...)
		total += len(ips)
	}
	if doh {
		fmt.Printf("حالت=DoH لیست=%s تعداد IP=%d دامنه=%s ورکر=%d تایم‌اوت=%s\n", listFile, len(ips), domain, m.cfg.workers, m.cfg.timeout)
		o, a := runOneDotDoh(ips, domain, m.cfg, 443, func(j job) Result { return checkDoH(j.ip, domain, qtypes, control, m.cfg.timeout) })
		open = append(open, o...)
		all = append(all, a...)
		total += len(ips)
	}
	finish(open, all, total, m.cfg)
}

// menuPickMode asks which check to run on ips and builds the jobs.
// It is shared by the custom-CIDR and IP-list scans, so both offer
// the same four modes (TCP, DNS, SNI, QUIC). Returns false when the
// user backed out (choice 0 / EOF).
func (m *menuState) menuPickMode(ips []string) ([]job, checker, bool) {
	mode := m.askChoice("حالت", []string{
		"TCP — تست پورت‌ها",
		"DNS — تست ریزالور با یک دامنه",
		"SNI — تست SNI با TLS روی پورت 443",
		"QUIC — پروب QUIC روی UDP/443",
	})
	if mode == 0 {
		return nil, nil, false
	}
	var jobs []job
	var check checker
	switch mode {
	case 1:
		portsStr := m.askString("پورت‌ها", "443,53,80")
		ports, err := parsePorts(portsStr)
		if err != nil {
			fmt.Printf("پورت خراب است: %v\n", err)
			return nil, nil, false
		}
		for _, ip := range ips {
			for _, p := range ports {
				jobs = append(jobs, job{ip: ip, port: p})
			}
		}
		check = tcpChecker(m.cfg.timeout)
	case 2:
		domain := m.askString("دامنه برای پرسیدن", "google.com")
		for _, ip := range ips {
			jobs = append(jobs, job{ip: ip, port: 53, domain: domain})
		}
		check = dnsChecker(m.cfg.timeout)
	case 3:
		sni := m.askString("نام SNI", "www.google.com")
		for _, ip := range ips {
			jobs = append(jobs, job{ip: ip, port: 443, sni: sni})
		}
		check = sniChecker(m.cfg.timeout)
	case 4:
		sni := m.askString("SNI برای QUIC ClientHello", "www.google.com")
		for _, ip := range ips {
			jobs = append(jobs, job{ip: ip, port: 443, sni: sni})
		}
		check = func(j job) Result { return checkQUIC(j.ip, j.sni, m.cfg.timeout) }
	}
	return jobs, check, true
}

// menuListScan: TCP / DNS / SNI / QUIC on every IP in a list file.
func (m *menuState) menuListScan() {
	fmt.Println()
	fmt.Println("--- اسکن لیست IP ---")
	path := m.askString("فایل لیست IP (هر خط یک IP)", dataPath(m.dataDir, "resolvers.txt"))
	ips, bad, err := loadIPList(path)
	if err != nil {
		fmt.Println(dataErrText(path, err))
		return
	}
	if bad > 0 {
		fmt.Printf("هشدار: %d خط خراب رد شد\n", bad)
	}
	fmt.Printf("لیست=%s تعداد IP=%d\n", path, len(ips))
	jobs, check, ok := m.menuPickMode(ips)
	if !ok {
		return
	}
	guardSize(len(jobs), m.cfg)
	open, all, total := runJobs(jobs, m.cfg, check)
	finish(open, all, total, m.cfg)
}

// menuDiff: compare two results files and print what changed.
func (m *menuState) menuDiff() {
	fmt.Println()
	fmt.Println("--- مقایسه‌ی دو فایل نتیجه ---")
	fmt.Println("باز شدن‌های جدید، بسته شدن‌های جدید و تغییر رأی‌ها")
	fmt.Println("را نشان می‌دهد (مثلاً تمیز به هایجک‌شده) بین دو اجرا.")
	oldPath := m.askString("فایل نتیجه‌ی قدیمی", "results.json")
	newPath := m.askString("فایل نتیجه‌ی جدید", "results-new.json")
	if err := runDiff(oldPath, newPath); err != nil {
		fmt.Printf("مقایسه نشد: %v\n", err)
		return
	}
	fmt.Println("مقایسه بالا ذخیره شد (اسکنی انجام نشد).")
}

// menuSettings: change the output prefix, tag, CSV, rate, workers and
// timeout used by the next scans in this menu session.
func (m *menuState) menuSettings() {
	fmt.Println()
	fmt.Println("--- تنظیمات ---")
	fmt.Printf("فعلی: خروجی=%q برچسب=%q ‏CSV=%v سرعت=%d در ثانیه ورکر=%d تایم‌اوت=%s\n",
		m.cfg.out, m.cfg.tag, m.cfg.csvOut, m.cfg.rate, m.cfg.workers, m.cfg.timeout)
	fmt.Println("(روی هر خط اینتر بزن تا همان مقدار بماند.)")
	m.cfg.out = m.askString("پیشوند فایل خروجی", m.cfg.out)
	m.cfg.tag = m.askString("برچسب روی نتیجه‌ها (خالی = بدون برچسب)", m.cfg.tag)
	m.cfg.csvOut = m.askBool("فایل CSV هم ذخیره شود؟", m.cfg.csvOut)
	m.cfg.rate = m.askInt("حد سرعت، بررسی در ثانیه (۰ = نامحدود)", m.cfg.rate, 0, 100000)
	m.cfg.workers = m.askInt("ورکر (بررسی‌های موازی)", m.cfg.workers, 1, 1000)
	to := m.askString("تایم‌اوت هر بررسی (مثلاً 2s یا 500ms)", m.cfg.timeout.String())
	if d, err := time.ParseDuration(to); err == nil && d > 0 {
		m.cfg.timeout = d
	} else {
		fmt.Printf("تایم‌اوت %q خراب است — همان %s می‌ماند\n", to, m.cfg.timeout)
	}
	fmt.Printf("ذخیره شد: خروجی=%q برچسب=%q ‏CSV=%v سرعت=%d در ثانیه ورکر=%d تایم‌اوت=%s\n",
		m.cfg.out, m.cfg.tag, m.cfg.csvOut, m.cfg.rate, m.cfg.workers, m.cfg.timeout)
}

// menuSNIScan: pick an SNI (or several) and target IPs.
func (m *menuState) menuSNIScan() {
	cfg := m.cfg
	fmt.Println()
	fmt.Println("--- اسکن SNI ---")
	how := m.askChoice("یک SNI یا یک لیست کامل؟", []string{
		"یک SNI — از data/sni-candidates.txt انتخاب کن یا خودم بنویسم",
		"فایل لیست SNI — همه‌ی نام‌های data/sni-candidates.txt تست شوند",
	})
	if how == 0 {
		return
	}
	sniFile := dataPath(m.dataDir, "sni-candidates.txt")
	var snis []string
	if how == 2 {
		list, err := loadDomains(sniFile)
		if err != nil {
			fmt.Println(dataErrText(sniFile, err))
			return
		}
		snis = list
		fmt.Printf("دارم %d نام SNI را از %s تست می‌کنم.\n", len(snis), sniFile)
	} else {
		cands, _ := loadDomains(sniFile)
		if len(cands) > 0 {
			opts := append([]string{}, cands...)
			opts = append(opts, "خودم می‌نویسم")
			pick := m.askChoice("کدام SNI؟", opts)
			if pick == 0 {
				return
			}
			if pick == len(opts) {
				snis = []string{m.askString("نام SNI", "www.google.com")}
			} else {
				snis = []string{cands[pick-1]}
			}
		} else {
			snis = []string{m.askString("نام SNI", "www.google.com")}
		}
	}
	var defTargets string
	if m.computer || m.inIran {
		// Outbound view: handshake to well-known foreign IPs with this SNI.
		defTargets = "1.1.1.1/32,8.8.8.8/32,9.9.9.9/32"
		fmt.Println("تست از داخل: TLS handshake به IPهای معروف با این SNI.")
	} else {
		// Inbound view: test Iran IPs with this SNI.
		defTargets = "2.57.3.0/24"
		fmt.Println("تست از بیرون: TLS handshake به IPهای ایران با این SNI.")
		fmt.Println("(پیش‌فرض اولین رنج در data/iran-ranges.txt است — اگر می‌خواهی به رنجی که اجازه‌ی تستش را داری عوضش کن)")
	}
	raw := m.askString("CIDR هدف (با کاما جدا کن)", defTargets)
	var ips []string
	for _, c := range strings.Split(raw, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		expanded, err := expandCIDR(c)
		if err != nil {
			fmt.Printf("CIDR خراب است %q: %v\n", c, err)
			return
		}
		ips = append(ips, expanded...)
	}
	if len(ips) > 65536 {
		fmt.Printf("رنج خیلی بزرگ است: %d ‏IP (حداکثر 65536).\n", len(ips))
		return
	}
	var jobs []job
	for _, ip := range ips {
		for _, sni := range snis {
			jobs = append(jobs, job{ip: ip, port: 443, sni: sni})
		}
	}
	fmt.Printf("SNI=%v هدف‌ها=%d\n", snis, len(ips))
	open, all, total := runJobs(jobs, cfg, sniChecker(cfg.timeout))
	finish(open, all, total, cfg)
}

// menuTCPScan: TCP scan — Iran ranges (sampled) or a custom CIDR,
// in one item: first ask which range, then run that scan.
func (m *menuState) menuTCPScan() {
	fmt.Println()
	fmt.Println("--- اسکن TCP ---")
	which := m.askChoice("کدام رنج؟", []string{
		"رنج‌های ایران — نمونه‌ای، نه همه‌ی کشور",
		"CIDR دلخواه — یک رنج که خودم می‌دهم",
	})
	if which == 0 {
		return
	}
	if which == 1 {
		m.menuRangesScan()
	} else {
		m.menuCustomCIDR()
	}
}

// menuRangesScan: sampled TCP scan of the Iran ranges file.
func (m *menuState) menuRangesScan() {
	cfg := m.cfg
	fmt.Println()
	fmt.Println("--- اسکن TCP رنج‌های ایران (نمونه‌ای) ---")
	rangesFile := dataPath(m.dataDir, "iran-ranges.txt")
	fmt.Println("کل فایل حدود ۱۰٫۸ میلیون IP دارد. ما هیچ‌وقت همه را اسکن نمی‌کنیم.")
	fmt.Println("نمونه از هر دو سر هر رنج برداشته می‌شود.")
	maxDef := 1000
	maxAllowed := 100000
	if m.computer {
		maxDef = 200
		maxAllowed = 500
	}
	maxIPs := m.askInt("چند IP نمونه بردارم؟", maxDef, 1, maxAllowed)
	shuffle := m.askBool("نمونه قاطی شود؟", false)
	portsStr := m.askString("پورت‌ها", "443,53,80")
	ports, err := parsePorts(portsStr)
	if err != nil {
		fmt.Printf("پورت خراب است: %v\n", err)
		return
	}
	ips, err := sampleRanges(rangesFile, maxIPs, shuffle)
	if err != nil {
		fmt.Println(dataErrText(rangesFile, err))
		return
	}
	var jobs []job
	for _, ip := range ips {
		for _, p := range ports {
			jobs = append(jobs, job{ip: ip, port: p})
		}
	}
	fmt.Printf("%d ‏IP در %d پورت = %d بررسی.\n", len(ips), len(ports), len(jobs))
	open, all, total := runJobs(jobs, cfg, tcpChecker(cfg.timeout))
	finish(open, all, total, cfg)
}

// menuFullSweep runs quick check + resolver sweep + SNI + ranges sample.
func (m *menuState) menuFullSweep() {
	cfg := m.cfg
	fmt.Println()
	fmt.Println("--- اسکن کامل ---")
	fmt.Println("این‌ها اجرا می‌شود: بررسی سریع، اسکن کامل ریزالورها، اسکن SNI،")
	fmt.Println("و نمونه‌ی ۱۰۰۰ تایی از رنج‌های ایران. کمی طول می‌کشد.")
	if !m.confirm("اسکن کامل را شروع کنم؟") {
		return
	}
	var all, allVerdicts []Result
	total := 0

	// 1. Sites.
	if domains, err := loadDomains(dataPath(m.dataDir, "sites.txt")); err == nil {
		o, a, t := runSiteScan(domains, cfg, checkSite)
		all = append(all, o...)
		allVerdicts = append(allVerdicts, a...)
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
		o, a, t := runJobs(jobs, cfg2, dnsChecker(cfg2.timeout))
		all = append(all, o...)
		allVerdicts = append(allVerdicts, a...)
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
	o, a, t := runJobs(jobs, cfg, sniChecker(cfg.timeout))
	all = append(all, o...)
	allVerdicts = append(allVerdicts, a...)
	total += t
	// 4. Ranges sample.
	if ips, err := sampleRanges(dataPath(m.dataDir, "iran-ranges.txt"), 1000, false); err == nil {
		var jobs2 []job
		for _, ip := range ips {
			for _, p := range []int{443, 53, 80} {
				jobs2 = append(jobs2, job{ip: ip, port: p})
			}
		}
		o, a, t := runJobs(jobs2, cfg, tcpChecker(cfg.timeout))
		all = append(all, o...)
		allVerdicts = append(allVerdicts, a...)
		total += t
	}
	finish(all, allVerdicts, total, cfg)
}

// menuCustomCIDR: one CIDR, any mode (TCP, DNS, SNI or QUIC).
func (m *menuState) menuCustomCIDR() {
	fmt.Println()
	fmt.Println("--- اسکن CIDR دلخواه ---")
	cidr := m.askString("CIDR (مثلاً 1.2.3.0/24 یا 8.8.8.8/32)", "8.8.8.8/32")
	ips, err := expandCIDR(cidr)
	if err != nil {
		fmt.Printf("CIDR خراب است: %v\n", err)
		return
	}
	if len(ips) > 65536 {
		fmt.Printf("رنج خیلی بزرگ است: %d ‏IP (حداکثر 65536).\n", len(ips))
		return
	}
	jobs, check, ok := m.menuPickMode(ips)
	if !ok {
		return
	}
	guardSize(len(jobs), m.cfg)
	open, all, total := runJobs(jobs, m.cfg, check)
	finish(open, all, total, m.cfg)
}

// menuSubdomains: find SNI bug-host candidates for one base domain.
func (m *menuState) menuSubdomains() {
	cfg := m.cfg
	fmt.Println()
	fmt.Println("--- اسکن ساب‌دامین (bug-host) ---")
	fmt.Println("پیشوندهای رایج (www، api، cdn و ...) را روی یک دامنه‌ی پایه")
	fmt.Println("امتحان می‌کند، هر کدام را resolve می‌کند و به‌عنوان SNI با TLS تست می‌کند.")
	base := m.askString("دامنه‌ی پایه (مثلاً google.com)", "google.com")
	prefixFile := dataPath(m.dataDir, "subdomains.txt")
	prefixes, err := loadPrefixes(prefixFile)
	if err != nil {
		fmt.Println(dataErrText(prefixFile, err))
		return
	}
	fmt.Printf("دارم %d پیشوند را روی %s تست می‌کنم...\n", len(prefixes), base)
	open, all, total := runSubdomainScan(base, prefixes, cfg)
	fmt.Printf("بررسی‌شده: %d، باز: %d.\n", total, len(open))
	finish(open, all, total, cfg)
}

// menuReverse: group the sites file by resolved IP.
func (m *menuState) menuReverse() {
	cfg := m.cfg
	fmt.Println()
	fmt.Println("--- IP معکوس ---")
	fmt.Println("هر دامنه‌ی sites.txt را resolve می‌کند و نشان می‌دهد")
	fmt.Println("کدام دامنه‌ها یک IP مشترک دارند — IPای که دامنه‌های")
	fmt.Println("زیادی دارد، کاندید SNI fronting است.")
	domains, err := loadDomains(dataPath(m.dataDir, "sites.txt"))
	if err != nil {
		fmt.Println(dataErrText(dataPath(m.dataDir, "sites.txt"), err))
		return
	}
	runReverse(domains, cfg)
}

// menuQUIC: UDP/443 QUIC probe on target IPs.
func (m *menuState) menuQUIC() {
	cfg := m.cfg
	fmt.Println()
	fmt.Println("--- تست QUIC (UDP/443) ---")
	fmt.Println("به هر هدف یک QUIC Initial می‌فرستد. هر جواب UDP یعنی")
	fmt.Println("آنجا یک QUIC stack گوش می‌دهد.")
	raw := m.askString("CIDR هدف (با کاما جدا کن)", "8.8.8.8/32")
	sni := m.askString("SNI برای QUIC ClientHello", "www.google.com")
	var ips []string
	for _, c := range strings.Split(raw, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		expanded, err := expandCIDR(c)
		if err != nil {
			fmt.Printf("CIDR خراب است %q: %v\n", c, err)
			return
		}
		ips = append(ips, expanded...)
	}
	if len(ips) > 65536 {
		fmt.Printf("رنج خیلی بزرگ است: %d ‏IP (حداکثر 65536).\n", len(ips))
		return
	}
	var jobs []job
	for _, ip := range ips {
		jobs = append(jobs, job{ip: ip, port: 443, sni: sni})
	}
	fmt.Printf("هدف‌های QUIC=%d ‏SNI=%s\n", len(ips), sni)
	open, all, total := runJobs(jobs, cfg, func(j job) Result { return checkQUIC(j.ip, j.sni, cfg.timeout) })
	finish(open, all, total, cfg)
}

// menuRecheck: test only the hosts that were open last time.
func (m *menuState) menuRecheck() {
	cfg := m.cfg
	fmt.Println()
	fmt.Println("--- بررسی دوباره‌ی نتایج باز قبلی ---")
	path := m.askString("فایل نتیجه‌ی قبلی", "results.json")
	jobs, err := loadRecheck(path)
	if err != nil {
		fmt.Printf("فایل %s خوانده نشد: %v\n", path, err)
		return
	}
	fmt.Printf("%d هدفِ قبلاً باز پیدا شد.\n", len(jobs))
	mode := m.askChoice("با کدام حالت دوباره بررسی شود؟", []string{
		"TCP — همان پورت‌های قبلی",
		"DNS — پرسیدن یک دامنه",
		"SNI — TLS handshake با یک SNI",
	})
	if mode == 0 {
		return
	}
	var check checker
	switch mode {
	case 1:
		check = tcpChecker(cfg.timeout)
	case 2:
		domain := m.askString("دامنه برای پرسیدن", "google.com")
		for i := range jobs {
			jobs[i].port = 53
			jobs[i].domain = domain
		}
		check = dnsChecker(cfg.timeout)
	case 3:
		sni := m.askString("نام SNI", "www.google.com")
		for i := range jobs {
			jobs[i].port = 443
			jobs[i].sni = sni
		}
		check = sniChecker(cfg.timeout)
	}
	open, all, total := runJobs(jobs, cfg, check)
	finish(open, all, total, cfg)
}
