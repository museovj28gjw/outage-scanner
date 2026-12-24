// outage-scanner v5 — a fast, simple network scanner.
// Stdlib only, no external dependencies.
//
// Only 3 features, nothing else:
//  1. تست IP — TCP connect scan: a CIDR, or a sample from
//     data/iran-ranges.txt. Which IPs are open (ports, 443 default).
//  2. تست DNS — resolver sweep (data/resolvers.txt) with deep verdicts
//     vs trusted control resolvers: clean / hijacked / filtered /
//     refused / timeout. A + AAAA, DNSSEC flag, EDNS fallback,
//     wildcard probe. DoT (853) and DoH (443) only as opt-in parts
//     of the sweep, never on their own.
//  3. اسکن SNI — TLS handshake with an SNI on target IPs, SAN-aware
//     verdicts (match / wildcard / mismatch); SNI list mode tests
//     many SNIs against target IPs. This is for SNI-spoofing.
//
// What it does:
//  1. TCP mode (default): try to connect to each IP in a CIDR on given ports.
//  2. DNS mode (-dns google.com): send a DNS query to each IP on port 53 (UDP)
//     and record which IPs answer — those are working DNS resolvers.
//  3. SNI mode (-sni example.com): do a TLS handshake on port 443 with the
//     given SNI, and record which IPs complete it.
//  4. Resolver sweep (-resolvers file): test every IP in a resolver list
//     (data/resolvers.txt) with a DNS query.
//  5. SNI list (-sni-list file): test many SNI names against target IPs.
//  6. Ranges mode (-ranges file): sample IPs from a CIDR list file
//     (data/iran-ranges.txt) — never scans the whole file by default.
//     Clean IPs (-clean-ips N): sample N candidate Cloudflare IPs
//     spread across all its official ranges (part of the IP test).
//  7. Interactive menu: run with NO flags and answer the questions.
//     The menu has exactly 3 items — IP, DNS, SNI — plus 0 to exit.
//     No settings, no submenu, no setup questions up front; the
//     Iran/abroad view is asked once, only when the SNI scan needs it.
//
// v5 menu/installer fixes: Enter on the main menu no longer quits;
// every menu scan writes its own results-<kind>-<time>.json (no more
// overwriting); size guard, EOF checks and honest file errors in the
// menu; DNS replies are matched by transaction ID; install.sh opens
// the menu after installing.
//
// v4 fixes kept (from the scan engine): CIDR masked to the network
// address; IPv6 CIDR is a clear error, not a panic; the range-size
// guard runs before building the IP list; ALL verdicts are saved;
// stratified sampling, retry on timeout, EDNS fallback, DoH
// status-line parsing (Go fmt.Sscanf has no %*), -tag and -dns2.
//
// Output: two JSON files per scan — <out>.json (open results) and
// <out>-verdicts.json (every verdict). Nothing else is written.
// The data folder is found automatically (explicit -data, ./data,
// installed location).
//
// Two views matter, and a scan that needs one asks once per session:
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
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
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
	IP        string     `json:"ip"`
	Port      int        `json:"port"`
	Open      bool       `json:"open"`
	LatencyMs int64      `json:"latency_ms"`
	Mode      string     `json:"mode"`                 // "tcp", "dns" or "sni"
	Detail    string     `json:"detail"`               // e.g. DNS answer count, TLS certificate name
	Verdict   string     `json:"verdict,omitempty"`    // v3: clean / hijacked / filtered / refused / timeout / ...
	Answers   []string   `json:"answers,omitempty"`    // v3: DNS answer IPs (A + AAAA)
	DNSSEC    bool       `json:"dnssec,omitempty"`     // v3: AD bit seen in the reply
	EDNS      bool       `json:"edns,omitempty"`       // v3: OPT record seen in the reply
	Tag       string     `json:"tag,omitempty"`        // v4: -tag label (where the scan ran from)
	Vantage   string     `json:"vantage,omitempty"`    // v6: iran | abroad | mobile (where the scan ran from)
	TS        string     `json:"ts,omitempty"`         // v6: scan time, RFC3339 UTC
	Provider  string     `json:"provider,omitempty"`   // foreign-ranges section, e.g. Google / Gcore CDN
	Stability *Stability `json:"stability,omitempty"`  // v7: repeated-test quality of an open result
	Rank      int        `json:"rank,omitempty"`       // v7: position in the stability ranking (1 = best)
	DNSMatrix *DNSMatrix `json:"dns_matrix,omitempty"` // -dns-matrix: per-transport matrix detail
}

// job is one single check: an IP + port, plus the SNI/domain it needs.
type job struct {
	ip       string
	port     int
	sni      string // for SNI mode
	domain   string // for DNS mode
	provider string // foreign-ranges section name
}

// checker runs one job and returns its Result.
type checker func(j job) Result

// scanConfig holds the knobs shared by the CLI and the menu.
type scanConfig struct {
	workers   int
	timeout   time.Duration
	rate      int    // max checks per second, 0 = unlimited
	out       string // output file prefix, e.g. "results"
	yes       bool   // skip big-scan confirmations
	dataDir   string
	tag       string   // v4: -tag label stamped on every result
	vantage   string   // v6: iran | abroad | mobile, stamped on every result
	controls  []string // v7.2: control resolvers (reference for the reply-size test)
	repeat    int      // v7: stability re-tests per open result (<2 = off)
	rankCheck checker  // v7: checker used for the stability re-tests
}

func main() {
	// --- command-line flags ---
	cidrFlag := flag.String("cidr", "8.8.8.8/32", "CIDR range to scan, e.g. 1.2.3.0/24")
	portsFlag := flag.String("ports", "443,53,80", "comma-separated ports to try in TCP mode")
	workersFlag := flag.Int("workers", 100, "how many IPs to test at the same time")
	timeoutFlag := flag.Duration("timeout", 2*time.Second, "timeout per connection, e.g. 2s")
	dnsFlag := flag.String("dns", "", "DNS mode: domain to ask each resolver, e.g. google.com")
	sniFlag := flag.String("sni", "", "SNI mode: SNI name for TLS handshake on port 443, e.g. example.com")
	rangesFlag := flag.String("ranges", "", "CIDR list file to sample from, e.g. data/iran-ranges.txt")
	maxIPsFlag := flag.Int("max-ips", 1000, "max IPs to take from -ranges (never the whole file by default)")
	resolversFlag := flag.String("resolvers", "", "resolver sweep: file with one resolver IP per line, e.g. data/resolvers.txt")
	sniListFlag := flag.String("sni-list", "", "SNI mode with many names: file with one SNI per line, e.g. data/sni-candidates.txt")
	rateFlag := flag.Int("rate", 0, "max checks per second (0 = unlimited). Use it to avoid hammering a network.")
	outFlag := flag.String("out", "results", "output file prefix: results.json (open) and results-verdicts.json (all verdicts)")
	yesFlag := flag.Bool("yes", false, "skip the confirmation for very large scans")
	dataFlag := flag.String("data", "data", "directory with the data files (iran-ranges.txt, resolvers.txt, sni-candidates.txt)")
	shuffleFlag := flag.Bool("shuffle", false, "shuffle sampled IPs from -ranges instead of taking them in order")
	cleanIPsFlag := flag.Int("clean-ips", 0, "sample N candidate Cloudflare IPs spread across all its ranges (instead of -cidr/-ranges); combine with -seed for a reproducible list")
	qtypesFlag := flag.String("qtypes", "A,AAAA", "DNS record types for deep checks, e.g. A,AAAA,TXT")
	controlFlag := flag.String("control", defaultControls, "trusted control resolvers for hijack comparison")
	dotFlag := flag.Bool("dot", false, "also test DNS-over-TLS on port 853 (resolver sweeps only)")
	dohFlag := flag.Bool("doh", false, "also test DNS-over-HTTPS on port 443 (resolver sweeps only)")
	dnsMatrixFlag := flag.Bool("dns-matrix", false, "resolver sweeps: per-resolver protocol matrix UDP/53 + TCP/53 + DoT/853 + DoH/443 in parallel with tiered verdicts (requires -resolvers)")
	tagFlag := flag.String("tag", "", "label for this scan (e.g. foreign-server), saved in the results")
	// v6 flags: full Iran scan, staged SNI, TCP/53 probe, vantage.
	allRangesFlag := flag.Bool("all-ranges", false, "full Iran scan: every usable IP in data/iran-ranges.txt (needs -yes; run only from your own server)")
	seedFlag := flag.Int64("seed", 0, "permutation seed for the full Iran scan (same seed + same ranges = same order)")
	resumeFlag := flag.Bool("resume", false, "continue a full Iran scan from <out>.state.json")
	tlsVerifyFlag := flag.Bool("tls-verify", false, "full Iran scan: TLS handshake on open 443 (tls-ok / tcp-only)")
	sniBaselineFlag := flag.String("sni-baseline", "", "SNI mode: neutral control SNI on the same IP (empty = no SNI)")
	hostFlag := flag.String("host", "", "SNI mode: Host for the optional HTTP front-check (empty = skip)")
	tcp53Flag := flag.Bool("tcp53", false, "resolver sweeps: also dial TCP/53 on each resolver (same sweep)")
	vantageFlag := flag.String("vantage", "", "where the scan runs from: iran | abroad | mobile (stamped in results)")
	dns2Flag := flag.String("dns2", "", "second probe domain for resolver sweeps (accuracy: a resolver must answer both), e.g. cloudflare.com")
	repeatFlag := flag.Int("repeat", 5, "stability ranking: tests per open result (1 = off); the best ones are re-tested and ranked by loss, jitter, median")
	pathsFlag := flag.Bool("paths", false, "path probe (inside the IP test): TCP ports + UDP/53 DNS + QUIC on each target, ≤1 IP per /24, confirmed 2 of 3")
	pathsExtFlag := flag.Bool("paths-ext", false, "with -paths: more ports and UDP/853 (slower)")
	udpFlag := flag.Bool("udp", true, "with -paths: also probe UDP/53 (DNS) and UDP/443 (QUIC); -udp=false = TCP only")
	tcpPortsFlag := flag.String("tcp-ports", "", "with -paths: TCP ports to probe (default 443,80,8443,53,853)")
	menuFlag := flag.Bool("menu", false, "interactive menu: the 3 scans from a numbered list, no other flags needed (also starts with no flags at all)")
	// Android/Termux: the loader can leave the executable path as argv[1],
	// so flag.Args() would contain our own path as a positional argument
	// and validateCLI would reject a bare run. Drop that single duplicate
	// before flag.Parse(); real stray args still reach validateCLI.
	exePath := ""
	if exe, err := os.Executable(); err == nil {
		exePath = exe
		if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			exePath = resolved
		}
	}
	os.Args = dropSelfArg(os.Args, os.Args[0], exePath)
	flag.Parse()
	if *workersFlag < 1 || *workersFlag > 20000 {
		fatalf("-workers باید بین 1 و 20000 باشد")
	}
	if *timeoutFlag < 200*time.Millisecond || *timeoutFlag > 60*time.Second {
		fatalf("-timeout باید بین 200ms و 60s باشد")
	}
	if *rateFlag < 0 || *rateFlag > 1000000 {
		fatalf("-rate باید بین 0 و 1000000 باشد")
	}
	if *cleanIPsFlag < 0 || *cleanIPsFlag > 100000 {
		fatalf("-clean-ips حداکثر 100000")
	}
	if *maxIPsFlag < 1 || *maxIPsFlag > 1000000 {
		fatalf("-max-ips باید بین 1 و 1000000 باشد")
	}

	// -menu always opens the menu. With no flags at all the menu opens
	// too — but only when stdin is a real terminal (typing the bare
	// binary name in an SSH session, e.g. just `outage-scanner`).
	// Piped / non-terminal stdin with no flags is almost certainly a
	// mistake, so print usage instead of waiting on a dead input.
	setFlags := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	// Resolve the data folder once: explicit -data wins, else ./data,
	// else the installed location. Both the menu and the flags use it.
	// B11: refuse nonsense flag combinations BEFORE any network activity.
	if err := validateCLI(setFlags, flag.NArg(), flag.Args(), cliValues{
		sni: *sniFlag, sniList: *sniListFlag, host: *hostFlag, baseline: *sniBaselineFlag,
		tag: *tagFlag, out: *outFlag, dns: *dnsFlag, dns2: *dns2Flag, resolvers: *resolversFlag,
		allRanges: *allRangesFlag, repeat: *repeatFlag, paths: *pathsFlag, dnsMatrix: *dnsMatrixFlag,
	}); err != nil {
		fatalf("%v", err)
	}
	dataDir := resolveDataDir(*dataFlag, setFlags["data"])
	// v6: if no data directory exists on disk (e.g. a fresh offline
	// install), materialize the embedded data/ into a cache dir.
	// An existing directory is returned unchanged, never overwritten.
	// Only when -data was NOT given explicitly: an explicit -data
	// pointing at a missing dir must keep failing loudly with the
	// usual error, not silently fall back to the cache.
	if !setFlags["data"] {
		if dd, err := ensureDataDir(dataDir); err != nil {
			fmt.Fprint(os.Stderr, fa(fmt.Sprintf("هشدار: نتوانستم پوشه‌ی data را آماده کنم: %v\n", err)))
		} else {
			dataDir = dd
		}
	}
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
		yes:     *yesFlag,
		dataDir: dataDir,
		tag:     *tagFlag,
		vantage: *vantageFlag,
		repeat:  *repeatFlag,
	}
	if cfg.vantage != "" && cfg.vantage != "iran" && cfg.vantage != "abroad" && cfg.vantage != "mobile" {
		fatalf("bad -vantage %q: use iran, abroad or mobile", cfg.vantage)
	}
	for _, d := range []string{*dnsFlag, *dns2Flag, *sniFlag} {
		if d != "" && !validDomain(d) {
			fatalf("دامنه خراب است: %q (فقط اسم دامنه، بدون http:// و مسیر)", d)
		}
	}
	*dnsFlag, *dns2Flag, *sniFlag = normalizeDomain(*dnsFlag), normalizeDomain(*dns2Flag), normalizeDomain(*sniFlag)

	// Ports are parsed here (before the full-scan dispatch below):
	// the full scan needs them too, and only when -ports was set
	// explicitly; otherwise it defaults to just 443.
	ports, err := parsePorts(*portsFlag)
	if err != nil {
		fatalf("bad -ports %q: %v", *portsFlag, err)
	}
	if *cleanIPsFlag > 0 && !setFlags["ports"] {
		ports = []int{443} // trace verification only makes sense on 443
	}

	// --- full Iran scan (P0-A, v6): every usable IP in the ranges file.
	// Requires -all-ranges AND -yes (explicit confirmation); run only
	// from your own server. -resume continues from <out>.state.json.
	if *allRangesFlag {
		rangesFile := *rangesFlag
		if rangesFile == "" {
			rangesFile = dataPath(dataDir, "iran-ranges.txt")
		}
		var fsPorts []int
		if setFlags["ports"] {
			fsPorts = ports // nil = runFullScan defaults to [443]
		}
		// The full scan's own defaults (500 workers / 500 per sec) apply
		// unless the user set -workers / -rate explicitly; the tool-wide
		// -workers default (100) is NOT the full-scan default.
		fopts := fullScanOptions{
			RangesFile: rangesFile,
			Seed:       *seedFlag,
			Resume:     *resumeFlag,
			Ports:      fsPorts,
			TLSVerify:  *tlsVerifyFlag,
			Confirmed:  *yesFlag,
			Rate:       cfg.rate,
			Workers:    cfg.workers,
			OutPrefix:  cfg.out,
		}
		if !setFlags["workers"] {
			fopts.Workers = defaultFullScanWorkers // 500
			if isTermux() {
				fopts.Workers = 150 // phone: fewer sockets (v7)
			}
		}
		if !setFlags["rate"] {
			fopts.Rate = defaultFullScanRate // 500
			if isTermux() {
				fopts.Rate = 150
			}
		}
		stats, err := runFullScan(cfg, fopts)
		if err != nil {
			fatalf("%v", err)
		}
		if stats.Interrupted {
			os.Exit(130)
		}
		return
	}

	// --- resolver sweep mode (v3: deep verdicts against the control) ---
	if *resolversFlag != "" {
		domain := *dnsFlag
		if domain == "" {
			// example.com answers are compared against the control
			// resolvers (checked 2026-12-06: 8.8.8.8 and 1.1.1.1
			// return the same set), so a mismatch means hijack.
			// google.com answers vary by location and would cause
			// false "hijacked" verdicts.
			domain = "example.com"
		}
		if domain != "example.com" {
			fmt.Printf("\n⚠️ هشدار مهم: پاسخ‌های %s ممکن است بسته به موقعیت جغرافیایی یا CDN متفاوت باشند؛ نتیجهٔ hijacked ممکن است نادرست باشد.\n\n", domain)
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
		fmt.Printf("mode=dns-sweep file=%s resolvers=%d domain=%s qtypes=%s workers=%d timeout=%s rate=%d/s dot=%v doh=%v tcp53=%v\n",
			*resolversFlag, len(ips), domain, *qtypesFlag, cfg.workers, cfg.timeout, cfg.rate, *dotFlag, *dohFlag, *tcp53Flag)
		checkOutWritable(cfg)
		guardSize(len(ips), cfg)
		ctrls, cerr := parseControls(*controlFlag)
		if cerr != nil {
			fatalf("%v", cerr)
		}
		opts := resolverSweepOptions{
			domain:   domain,
			dns2:     *dns2Flag,
			qtypes:   qtypes,
			controls: ctrls,
			tcp53:    *tcp53Flag,
			dot:      *dotFlag,
			doh:      *dohFlag,
			matrix:   *dnsMatrixFlag,
		}
		open, all, total := runResolverSweep(ips, opts, cfg)
		finish(open, all, total, cfg)
		return
	}

	// -dot / -doh only work inside a resolver sweep (-resolvers);
	// there is no standalone DoT/DoH mode any more.
	if *dotFlag || *dohFlag {
		fatalf("-dot / -doh only work with -resolvers (the DNS sweep)")
	}

	// --- build the target IP list (CIDR / ranges file) ---
	var ips []string
	var providers map[string]string // set when -ranges is foreign-ranges.txt
	switch {
	case *cleanIPsFlag > 0:
		usedSeed := *seedFlag
		if usedSeed == 0 {
			usedSeed = time.Now().UnixNano()
		}
		ips, err = sampleCleanIPs(*cleanIPsFlag, usedSeed)
		if err != nil {
			fatalf("cannot sample clean IPs: %v", err)
		}
		fmt.Printf("clean-ips=%d sampled across %d Cloudflare ranges (seed=%d)\n", len(ips), len(cloudflareCIDRs), usedSeed)
	case *rangesFlag != "":
		if fileHasProviderSections(*rangesFlag) {
			// foreign-ranges.txt: same rules as the menu — fair per
			// provider, random hosts, and each result names its provider.
			// Foreign IPs are for a server INSIDE Iran (the menu offers
			// them only in the Iran view), so -vantage abroad is refused.
			if cfg.vantage == "abroad" {
				fatalf("رنج‌های خارج فقط برای سرور داخل ایران است (-vantage abroad با این فایل جور نیست)")
			}
			ips, providers, err = sampleForeignRanges(*rangesFlag, *maxIPsFlag)
		} else {
			ips, err = sampleRanges(*rangesFlag, *maxIPsFlag, *shuffleFlag)
		}
		if err != nil {
			fatalf("cannot sample ranges file %q: %v", *rangesFlag, err)
		}
		fmt.Printf("ranges=%s sampled=%d (max-ips=%d shuffle=%v)\n", *rangesFlag, len(ips), *maxIPsFlag, *shuffleFlag)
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

	if *pathsFlag {
		var tp []int
		if *tcpPortsFlag != "" {
			tp, err = parsePorts(normalizeInput(*tcpPortsFlag))
			if err != nil {
				fatalf("bad -tcp-ports: %v", err)
			}
		}
		if *sniFlag != "" || *sniListFlag != "" || *dnsFlag != "" {
			fatalf("-paths با -sni / -sni-list / -dns جور نیست")
		}
		cfg.out = strings.TrimSuffix(cfg.out, ".json") + "-paths"
		checkOutWritable(cfg)
		ips = onePer24(ips, *maxIPsFlag)
		runPathsCommon(ips, providers, cfg, *pathsExtFlag, *udpFlag, tp)
		return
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
		check = sniStagedChecker(cfg.timeout, *sniBaselineFlag, *hostFlag)
	case *sniFlag != "":
		mode = "sni"
		for _, ip := range ips {
			jobs = append(jobs, job{ip: ip, port: 443, sni: *sniFlag})
		}
		fmt.Printf("mode=%s sni=%s workers=%d timeout=%s\n", mode, *sniFlag, cfg.workers, cfg.timeout)
		check = sniStagedChecker(cfg.timeout, *sniBaselineFlag, *hostFlag)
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
				jobs = append(jobs, job{ip: ip, port: p, provider: providers[ip]})
			}
		}
		fmt.Printf("mode=%s ports=%v workers=%d timeout=%s\n", mode, ports, cfg.workers, cfg.timeout)
		if *cleanIPsFlag > 0 {
			check = cleanChecker(cfg.timeout)
		} else {
			check = tcpChecker(cfg.timeout)
		}
	}

	checkOutWritable(cfg)
	guardSize(len(jobs), cfg)
	cfg.repeat, cfg.rankCheck = *repeatFlag, check
	open, all, total := runJobs(jobs, cfg, check)
	finish(open, all, total, cfg)
}

func fatalf(format string, args ...any) {
	fmt.Fprintln(os.Stderr, fa(fmt.Sprintf(format, args...)))
	os.Exit(1)
}

// guardSize refuses absurdly large scans unless -yes was given.
// A single accidental run should never spray millions of packets.
func guardSize(jobs int, cfg scanConfig) {
	const hardLimit = 500000
	if jobs > hardLimit && !cfg.yes {
		fatalf("اسکن خیلی بزرگ است: %d بررسی (حد %d). رنج را کوچک‌تر کن، -max-ips را کم کن، یا اگر واقعاً همین را می‌خواهی -yes بده.", jobs, hardLimit)
	}
	if jobs > 100000 {
		fmt.Print(fa(fmt.Sprintf("هشدار: اسکن بزرگ — %d بررسی. کمی طول می‌کشد و ترافیک زیادی می‌سازد.\n", jobs)))
	}
}

// checkOutWritable verifies the output path can be written BEFORE a
// long scan, so results are not lost at the end. v7: it never touches an
// existing results file (it used to delete it), and it refuses to
// overwrite one silently unless -yes was given.
func checkOutWritable(cfg scanConfig) {
	if err := checkOutDir(cfg.out); err != nil {
		fatalf("مسیر خروجی قابل نوشتن نیست: %v", err)
	}
	if ex := existingOutputs(cfg.out); len(ex) > 0 && !cfg.yes {
		fatalf("فایل نتیجه از قبل هست (%s). با -out نام دیگری بده، یا اگر می‌خواهی رویش نوشته شود -yes بده.", strings.Join(ex, ", "))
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
		// IPv6 accepted too (v6): target LISTS only — ranges stay
		// IPv4-only in expandCIDR. net.ParseIP handles both; the
		// old ip.To4() == nil check rejected every IPv6 address.
		ip := net.ParseIP(line)
		if ip == nil {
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

// parsePorts turns "443,53,80" into []int{443, 53, 80}.
func parsePorts(s string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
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

// resolverSweepOptions holds the knobs for a deep resolver sweep.
type resolverSweepOptions struct {
	domain   string
	dns2     string // second probe domain (v4), "" = none
	qtypes   []uint16
	controls []string
	tcp53    bool // also dial TCP/53 per resolver (same sweep)
	dot      bool // also test DoT on 853 for the same IPs
	doh      bool // also test DoH on 443 for the same IPs
	matrix   bool // -dns-matrix: per-resolver protocol matrix (opts out of the legacy passes)
}

// runResolverSweep runs the deep resolver sweep (v3/v4) over ips: A +
// AAAA (+ qtypes) with EDNS/DO, a wildcard-hijack probe, verdicts
// against the trusted control resolvers, optional DoT / DoH on the same
// IPs, and an optional second probe domain. It is the same code the
// -resolvers flag uses — the menu calls it too, so a sweep behaves
// identically from the menu and from the command line.
// domainHasWildcard asks the control resolvers for a random
// subdomain; if they answer, the domain itself has a wildcard and
// the per-resolver wildcard probe must be skipped (no limitation:
// the rest of the verdict logic still runs).
func domainHasWildcard(domain string, controls []string, timeout time.Duration) bool {
	for _, c := range controls {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		rep, err := queryDNSFull(c, randomLabel()+"."+domain, 1, false, timeout)
		if err == nil && rep.rcode == 0 && len(rep.a) > 0 {
			return true
		}
	}
	return false
}

func runResolverSweep(ips []string, opts resolverSweepOptions, cfg scanConfig) ([]Result, []Result, int) {
	if opts.matrix {
		mopts := dnsMatrixOptions{domain: opts.domain, dns2: opts.dns2, qtypes: opts.qtypes, timeout: cfg.timeout, rate: cfg.rate, controls: opts.controls}
		return runDNSMatrixSweep(ips, mopts, cfg)
	}
	control := resolveControl(opts.domain, opts.controls, cfg.timeout)
	if !control.ok {
		fmt.Printf("warning: control resolvers %v did not answer — verdicts will be 'open-unverified'\n", opts.controls)
	}
	dc := deepDNSConfig{domain: opts.domain, qtypes: opts.qtypes, controls: opts.controls, timeout: cfg.timeout, tcp53: opts.tcp53, skipWildcard: domainHasWildcard(opts.domain, opts.controls, cfg.timeout)}
	jobs := make([]job, 0, len(ips))
	for _, ip := range ips {
		jobs = append(jobs, job{ip: ip, port: 53, domain: opts.domain})
	}
	if control.badControls > 0 {
		fmt.Println(fa(fmt.Sprintf("هشدار: جواب %d کنترل آی‌پی خصوصی/ساختگی بود و نادیده گرفته شد.", control.badControls)))
	}
	open, all := runJobsCollect(jobs, cfg, dnsDeepChecker(dc, control))
	printVerdicts(all)
	printFastest(open, 10)
	rankDNS(open, all, control, opts.domain, cfg)
	total := len(jobs)
	// Optional DoT / DoH on the same IPs.
	if opts.dot && !wasInterrupted() {
		fmt.Println(fa("--- DoT (853) ---"))
		dotCheck := func(j job) Result { return checkDoT(j.ip, opts.domain, opts.qtypes, control, cfg.timeout) }
		o2, a2 := runOneDotDoh(ips, opts.domain, cfg, 853, dotCheck)
		open = append(open, o2...)
		all = append(all, a2...)
		total += len(ips)
	}
	if opts.doh && !wasInterrupted() {
		fmt.Println(fa("--- DoH (443) ---"))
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
		if wasInterrupted() {
			return open, all, total
		}
		control2 := resolveControl(opts.dns2, opts.controls, cfg.timeout)
		control2.lenient = true
		dc2 := dc
		dc2.domain = opts.dns2
		dc2.skipWildcard = domainHasWildcard(opts.dns2, opts.controls, cfg.timeout)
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

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

func tcpChecker(timeout time.Duration) checker {
	return func(j job) Result { r := checkTCP(j.ip, j.port, timeout); r.Provider = j.provider; return r }
}

func dnsChecker(timeout time.Duration) checker {
	return func(j job) Result { return checkDNS(j.ip, j.domain, timeout) }
}

// (v6: sniChecker was replaced by sniStagedChecker in snistage.go —
// staged verdicts, baseline/control, optional front-check.)

// checkTCP tries a TCP connection to ip:port and measures the time.
func checkTCP(ip string, port int, timeout time.Duration) Result {
	start := time.Now()
	var conn net.Conn
	err := retryLocal(func() error {
		var derr error
		conn, derr = net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprint(port)), timeout)
		return derr
	})
	lat := time.Since(start).Milliseconds()
	if err != nil {
		r := Result{IP: ip, Port: port, Open: false, LatencyMs: lat, Mode: "tcp"}
		if isLocalErr(err) {
			r.Verdict = "local-error" // our socket limit, not the target
			r.Detail = "محدودیت سوکت/فایل روی همین دستگاه؛ این نتیجه درباره‌ی هدف چیزی نمی‌گوید"
		}
		return r
	}
	conn.Close()
	return Result{IP: ip, Port: port, Open: true, LatencyMs: lat, Mode: "tcp"}
}

// normalizeDomain trims space and one trailing dot. validDomain is
// deliberately permissive (underscores and punycode allowed) — it only
// rejects input that would build a broken DNS packet: URL syntax,
// empty/overlong labels, spaces.
func normalizeDomain(d string) string {
	return strings.TrimSuffix(strings.TrimSpace(d), ".")
}

func validDomain(d string) bool {
	d = normalizeDomain(d)
	if d == "" || len(d) > 253 || strings.ContainsAny(d, " /:\\?#@") {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	return true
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
	return buildDNSQueryTypeEDNS(domain, qtype, dnssec, 1232) // unchanged default
}

// buildDNSQueryTypeEDNS is buildDNSQueryType with the advertised EDNS UDP
// buffer size as a parameter (only used when dnssec=true, which adds the
// OPT record). domain "." is the root.
func buildDNSQueryTypeEDNS(domain string, qtype uint16, dnssec bool, ednsSize int) []byte {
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
	if domain != "." && domain != "" {
		for _, label := range strings.Split(domain, ".") {
			q = append(q, byte(len(label)))
			q = append(q, label...)
		}
	}
	q = append(q, 0x00)                        // end of name
	q = append(q, byte(qtype>>8), byte(qtype)) // QTYPE
	q = append(q, 0x00, 0x01)                  // QCLASS = IN
	if dnssec {
		// OPT record: root name, type 41, UDP size, TTL = extended
		// rcode 0, version 0, flags DO bit (0x8000).
		q = append(q, 0x00)
		q = append(q, 0x00, 0x29)
		q = append(q, byte(ednsSize>>8), byte(ednsSize))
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
// dnsPort is the resolver port (a variable only so tests can use a local server).
var dnsPort = "53"

func newDNSClient(resolverIP string, timeout time.Duration) (*dnsClient, error) {
	var conn net.Conn
	err := retryLocal(func() error {
		var derr error
		conn, derr = net.DialTimeout("udp", net.JoinHostPort(resolverIP, dnsPort), timeout)
		return derr
	})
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
		q := buildDNSQueryType(domain, qtype, dnssec)
		c.conn.SetDeadline(time.Now().Add(c.timeout))
		if _, err := c.conn.Write(q); err != nil {
			return dnsReply{}, err
		}
		buf := make([]byte, 4096)
		for {
			n, err := c.conn.Read(buf)
			if err != nil {
				lastErr = err
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break // retry once
				}
				return dnsReply{}, err
			}
			// A late reply to an EARLIER query (a retry, or the previous
			// qtype) on this shared socket must not be taken as the answer
			// to this one: the transaction ID has to match.
			if n < 2 || buf[0] != q[0] || buf[1] != q[1] {
				continue
			}
			return parseDNSResponseFull(buf[:n])
		}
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
	ok          bool // at least one control answered NOERROR with answers
	single      bool // only one control answered (weaker evidence)
	disagree    bool // the controls answered differently from each other
	a           []string
	aaaa        []string
	lenient     bool // v7: 2nd domain — CDN answers that differ are "answered", not "hijacked"
	badControls int  // v7: controls whose answer was private/bogon and so ignored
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
		ok, bad bool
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
				if allPublic(rep.a) {
					r.a = rep.a
					r.ok = true
				} else {
					r.bad = true
				}
			}
			if rep, err := client.query(domain, 28, false); err == nil && rep.rcode == 0 && len(rep.aaaa) > 0 {
				if allPublic(rep.aaaa) {
					r.aaaa = rep.aaaa
					r.ok = true
				} else {
					r.bad = true
				}
			}
			results[i] = r
		}(i, c)
	}
	wg.Wait()
	seenA := map[string]bool{}
	seenAAAA := map[string]bool{}
	var perControl [][]string
	for _, r := range results {
		if r.bad {
			cs.badControls++
		}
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
		// SERVFAIL is a resolver/upstream failure, not proof of filtering
		// (v6 called it "filtered" when the control resolved).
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
	// Blockpage: the resolver answered, but with a filter-page IP
	// (the well-known Iranian filter range 10.10.34.0/23) instead
	// of the real address. It is alive, so open=true, but the
	// answer is a blockpage, not the site.
	// NOTE: only the known filter range is reclassified here, not
	// every private IP — the existing test pins 10.0.0.1 as
	// "hijacked", and parse_test.go must not change. Decided (v6.1,
	// user-approved): keep it this way; other private answers only
	// get a "private-answer" label in Detail, no new verdict.
	if isFilterRangeAnswer(append(append([]string{}, rep.a...), rep.aaaa...)) {
		return "blockpage", true
	}
	if control.lenient && !isPrivateAnswer(append(append([]string{}, rep.a...), rep.aaaa...)) {
		return "answered", true // public answer that differs from the control: normal for a CDN
	}
	return "hijacked", true // answers, but none match the control
}

// allPublic reports whether every IP is a routable public address —
// the only kind a control answer may be (a private/bogon/filter-page
// control answer means the control itself is being tampered with).
func allPublic(ips []string) bool {
	if len(ips) == 0 {
		return false
	}
	for _, s := range ips {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsPrivate() ||
			ipInNets(ip, privateNets) || ipInNets(ip, filterPageNets) || ipInNets(ip, []*net.IPNet{cgnatNet}) {
			return false
		}
	}
	return true
}

// parseControls validates a -control list: IP literals only, no empties.
func parseControls(s string) ([]string, error) {
	var out []string
	for _, p := range strings.Split(normalizeInput(s), ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf("-control یک مورد خالی دارد")
		}
		if net.ParseIP(p) == nil {
			return nil, fmt.Errorf("-control فقط آی‌پی می‌پذیرد، نه %q", p)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("-control خالی است")
	}
	return out, nil
}

// defaultControls are the trusted control resolvers (4, so one outage or
// one tampered answer does not blind the sweep).
const defaultControls = "8.8.8.8,1.1.1.1,9.9.9.9,208.67.222.222"

// dialVerdict turns a dial error into a verdict: a real timeout stays
// "timeout"; a refused/closed port is "closed" (instant, not a timeout).
func dialVerdict(err error) string {
	if err == nil {
		return "timeout"
	}
	if isLocalErr(err) {
		return "local-error" // v7: our own socket limit is not "closed"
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
	domain       string
	qtypes       []uint16
	controls     []string
	timeout      time.Duration
	tcp53        bool // also dial TCP/53 on the same resolver (same sweep, not a separate feature)
	skipWildcard bool // test domain itself has a wildcard: probe would false-positive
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
		if isLocalErr(err) {
			base.Verdict = "local-error"
			base.Detail = "محدودیت سوکت/فایل روی همین دستگاه (نه مشکل ریزالور)"
		} else {
			base.Verdict = "timeout"
			base.Detail = "cannot dial UDP/53"
		}
		return base
	}
	defer client.close()
	var allAnswers []string
	var dnssec, edns bool
	var firstReply dnsReply
	var replyOK, haveFirst, icmpRefused bool
	for _, qt := range dc.qtypes {
		// DO-bit first, plain fallback (item 9).
		rep, err := client.queryEDNS(dc.domain, qt)
		if err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) {
				icmpRefused = true // ICMP port-unreachable: the host answered, no DNS service
			}
			continue
		}
		replyOK = true
		if qt == 1 || !haveFirst {
			firstReply = rep // prefer the A reply; else the first one we got
		}
		haveFirst = true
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
		if icmpRefused {
			base.Verdict = "closed"
			base.Detail = "icmp-port-unreachable: میزبان رسید ولی سرویس DNS ندارد"
			return base
		}
		base.Verdict = "timeout"
		base.Detail = "no reply"
		return base
	}
	// Wildcard probe: a random subdomain must NXDOMAIN. Any answer = hijack.
	wildcard := false
	if !dc.skipWildcard {
		wrep, werr := client.query(randomLabel()+"."+dc.domain, 1, false)
		if werr == nil && wrep.rcode == 0 && len(wrep.a) > 0 {
			wildcard = true
		}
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
	if verdict == "hijacked" {
		controlIPs := append(append([]string(nil), control.a...), control.aaaa...)
		base.Detail += fmt.Sprintf(" answer_ips=%v control_ips=%v", diagnosticIPs(allAnswers), diagnosticIPs(controlIPs))
	}
	if verdict == "hijacked" && isPrivateAnswer(allAnswers) {
		base.Detail += " private-answer"
	}
	if dnssec {
		base.Detail += " dnssec"
	}
	if edns {
		base.Detail += " edns"
	}
	// Optional TCP/53 probe, same sweep: a resolver that answers DNS
	// over UDP but refuses TCP/53 (or vice versa) behaves differently
	// under filtering. Only when dc.tcp53 is set.
	if dc.tcp53 {
		if checkTCP53(ip, dc.timeout) {
			base.Detail += " tcp53=open"
		} else {
			base.Detail += " tcp53=closed"
		}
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
	var replyOK, haveFirst bool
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
		if qt == 1 || !haveFirst {
			firstReply = rep // prefer the A reply; else the first one we got
		}
		haveFirst = true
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
	if verdict == "hijacked" && isPrivateAnswer(allAnswers) {
		base.Detail += " private-answer"
	}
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
	if verdict == "hijacked" && isPrivateAnswer(allAnswers) {
		base.Detail += " private-answer"
	}
	return base
}

// readHTTPBody reads one HTTP/1.1 response and returns its body + status.
// Handles Content-Length and chunked bodies; anything else is read to EOF.
const maxHTTPBody = 1 << 20 // 1 MiB cap: trace/DoH bodies are tiny

func readHTTPBody(conn net.Conn) ([]byte, int, error) {
	br := bufio.NewReader(io.LimitReader(conn, maxHTTPBody+64*1024))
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
			if n, ok := parseContentLength(line); ok {
				length = n
			}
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
			n, err := strconv.ParseInt(strings.Split(sizeLine, ";")[0], 16, 64)
			if n < 0 || n > maxHTTPBody || int64(len(body))+n > maxHTTPBody {
				return body, status, fmt.Errorf("HTTP chunk too large: %d", n)
			}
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
	if length > maxHTTPBody {
		return nil, status, fmt.Errorf("HTTP Content-Length too large: %d", length)
	}
	if length >= 0 {
		body := make([]byte, length)
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, status, err
		}
		return body, status, nil
	}
	body, _ := io.ReadAll(io.LimitReader(br, maxHTTPBody)) // EOF/close: whatever we got is the body
	return body, status, nil
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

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
// dirHasDataFiles: a stray empty ./data folder must not shadow the
// installed/embedded data.
func dirHasDataFiles(dir string) bool {
	for _, name := range []string{"resolvers.txt", "iran-ranges.txt", "sni-candidates.txt"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

func resolveDataDir(explicit string, wasSet bool) string {
	if wasSet {
		return explicit
	}
	if dirHasDataFiles("data") {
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
// dataPath returns dir/name. B13: if that single file is missing from a
// user's (partial) data directory but is embedded in the binary, the
// embedded copy in the cache directory is used instead — per file, so a
// half-filled data folder no longer breaks the menu.
func dataPath(dir, name string) string {
	p := filepath.Join(dir, name)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	if !dirExists(dir) {
		return p // a missing dir stays a loud error (explicit -data typo)
	}
	if fp, ok := embeddedFallback(name); ok {
		return fp
	}
	return p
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
	reader      *bufio.Reader
	dataDir     string
	cfg         scanConfig // output prefix, tag, rate, workers, timeout
	inIran      bool       // server location (Iran or abroad)
	viewSet     bool       // the Iran/abroad view was already asked once
	eof         bool       // stdin closed — stop the menu
	matrixAsked bool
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
// The 0 line reads "بازگشت" (back); the main menu uses askChoiceZero
// so its 0 line reads "خروج" (exit) instead.
func (m *menuState) askChoice(title string, options []string) int {
	return m.askChoiceZero(title, "بازگشت", options)
}

func (m *menuState) askChoiceZero(title, zero string, options []string) int {
	return m.pick(title, zero, options, true)
}

// pick prints a numbered list and returns the chosen number (0 = the
// "zero" line). Digits are shown and asked in the same (Latin) form;
// Persian digits are still accepted when typed. emptyExits says what a
// bare Enter does: in sub-questions it means "back" (0); on the main
// menu it must NOT quit the program, so it just asks again. EOF always
// returns 0.
func (m *menuState) pick(title, zero string, options []string, emptyExits bool) int {
	fmt.Println()
	fmt.Println(paint("1;36", "▌ "+fa(title)))
	for i, o := range options {
		fmt.Printf("  %s %s\n", paint("1;32", fmt.Sprintf("%d)", i+1)), fa(o))
	}
	fmt.Printf("  %s %s\n", paint("1;31", "0)"), fa(zero))
	for {
		fmt.Printf("%s", paint("1", fa(fmt.Sprintf("انتخاب [0-%d]: ", len(options)))))
		s := m.readLine()
		if m.eof {
			return 0
		}
		if s == "" {
			if emptyExits {
				return 0
			}
			continue
		}
		if n, ok := parseMenuChoice(s, len(options)); ok {
			return n
		}
		fmt.Println(fa(fmt.Sprintf("عدد 0 تا %d را بنویس.", len(options))))
	}
}

func (m *menuState) askInt(prompt string, def, min, max int) int {
	for {
		fmt.Printf("%s [%d]: ", fa(prompt), def)
		s := m.readLine()
		if m.eof {
			return def
		}
		if n, ok := parseMenuInt(s, def, min, max); ok {
			return n
		}
		fmt.Println(fa(fmt.Sprintf("عدد %d تا %d را بنویس (یا اینتر برای %d).", min, max, def)))
	}
}

func (m *menuState) askString(prompt, def string) string {
	fmt.Printf("%s [%s]: ", fa(prompt), def)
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
	fmt.Printf("%s: ", fa(fmt.Sprintf("%s (بله/خیر، پیش‌فرض: %s)", prompt, defWord)))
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

// askView asks once per session whether the server is in Iran or
// abroad. Only scans that need the view call it (the SNI scan);
// the answer is remembered, so it is never asked twice.
// Returns false when the user backed out (0 / Enter / EOF).
func (m *menuState) askView() bool {
	if m.viewSet {
		return true
	}
	where := m.askChoice("سرور کجاست؟", []string{
		"ایران — از داخل به بیرون نگاه می‌کنیم",
		"خارج — از بیرون به IPهای ایران نگاه می‌کنیم",
	})
	if where == 0 || m.eof {
		return false
	}
	m.inIran = where == 1
	m.viewSet = true
	// v6: the view is also the vantage stamp for every result.
	if m.inIran {
		m.cfg.vantage = "iran"
	} else {
		m.cfg.vantage = "abroad"
	}
	return true
}

// scanOutName gives every menu scan its own output prefix, e.g.
// results-tcp-20261203-232000. Before this, every scan wrote
// results.json and silently overwrote the previous scan's files.
func scanOutName(kind string, t time.Time) string {
	return fmt.Sprintf("results-%s-%s", kind, t.Format("20060102-150405"))
}

// fileErrText: a missing file gets the "where is the data folder"
// help; any other error (e.g. a bad line inside the file) is shown as is,
// instead of wrongly claiming the file was not found.
func fileErrText(path string, err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return dataErrText(path, err)
	}
	return fmt.Sprintf("%s: %v", path, err)
}

// sizeOK is the menu's size guard. The command line uses guardSize
// (which exits the program); inside the menu a too-big scan must only
// be refused, not kill the whole menu.
func (m *menuState) sizeOK(checks int) bool {
	const hardLimit = 500000
	if checks > hardLimit {
		fmt.Println(fa(fmt.Sprintf("اسکن خیلی بزرگ است: %d بررسی (حد %d). تعداد را کم کن.", checks, hardLimit)))
		return false
	}
	if checks > 100000 {
		fmt.Println(fa(fmt.Sprintf("هشدار: اسکن بزرگ — %d بررسی. کمی طول می‌کشد.", checks)))
	}
	return true
}

// useColor: colors only on a real terminal; NO_COLOR=1 turns them off.
var useColor = os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && isTerminalFile(os.Stdout)

// paint wraps s in an ANSI style (e.g. "1;31" = bold red) when colors are on.
func paint(style, s string) string {
	if !useColor {
		return s
	}
	return "\x1b[" + style + "m" + s + "\x1b[0m"
}

// printLogo prints the شاهراه آزاد header for the numbered fallback menu.
// appVersion is defined in tui.go (brandVersion).
func printLogo() {
	fmt.Println()
	fmt.Println("  " + paint("1;36", fa(brandName)))
	fmt.Println("  " + paint("2", fa(brandTagline)+"  ·  "+appVersion))
	fmt.Println("  " + paint("2", "──────────────────────────────────────────────────────"))
	fmt.Println("  " + paint("2", brandChannel))
	fmt.Println("  " + paint("2", "──────────────────────────────────────────────────────"))
}

func runMenu(dataDir string) {
	m := &menuState{reader: bufio.NewReader(os.Stdin), dataDir: dataDir}
	// No menu-level Ctrl+C handler: scans handle it themselves and
	// save partial results / checkpoints (runJobsCollect, runFullScan).

	// No setup questions: the menu opens directly. The Iran/abroad
	// question is asked only when a scan really needs it, and only once.
	lim := currentLimits()
	m.cfg = scanConfig{workers: lim.Workers, timeout: lim.Timeout, rate: lim.Rate, out: "results", dataDir: dataDir, repeat: lim.Repeat}

	// v8: full-screen TUI home when a raw terminal is available;
	// otherwise the numbered menu below (pipes/tests unchanged).
	if runTUI(m) {
		// Printed after runTUI cleanup left the alternate screen.
		fmt.Println(fa("خداحافظ."))
		return
	}
	// Numbered fallback only: logo + warning here, never before the TUI.
	printLogo()
	fmt.Println()
	fmt.Println(paint("33", fa("هشدار: فقط رنج مجاز را اسکن کن.")))
	for {
		choice := m.pick("منوی اصلی", "خروج", []string{
			"تست IP (TCP)",
			"تست DNS ریزالورها",
			"اسکن SNI",
		}, false)
		if choice == 0 || m.eof {
			fmt.Println(fa("خداحافظ."))
			return
		}
		resetInterrupted() // a Ctrl+C in the last scan must not block the next one
		switch choice {
		case 1:
			m.menuTCPScan()
		case 2:
			m.menuResolverSweep()
		case 3:
			m.menuSNIScan()
		}
		if m.eof {
			return
		}
	}
}

// menuAutoScan is the numbered-menu twin of the TUI primary action:
// sample clean IPs, staged clean checker, finish(). No new scan code.
func (m *menuState) menuAutoScan() {
	fmt.Println()
	fmt.Println(fa("--- اسکن خودکار ---"))
	maxIPs := m.askInt("چند IP نمونه بردارم؟", 200, 1, 100000)
	if m.eof {
		return
	}
	ips, err := sampleCleanIPs(maxIPs, 0)
	if err != nil {
		fmt.Println(fa(err.Error()))
		return
	}
	if len(ips) == 0 {
		fmt.Println(fa("هیچ IP هدفی نیست."))
		return
	}
	if !m.sizeOK(len(ips) * 7) {
		return
	}
	jobs := make([]job, 0, len(ips))
	for _, ip := range ips {
		jobs = append(jobs, job{ip: ip, port: 443})
	}
	cfg := m.cfg
	cfg.out = scanOutName("auto", time.Now())
	check := cleanChecker(cfg.timeout)
	cfg.rankCheck = check
	open, all, total := runJobs(jobs, cfg, check)
	finish(open, all, total, cfg)
}

// menuResolverSweep: the whole resolvers file, deep hijack check, with
// an optional DoT / DoH pass on the same IPs.
// It calls runResolverSweep — the same code the -resolvers flag uses.
func (m *menuState) menuResolverSweep() {
	fmt.Println()
	fmt.Println(fa("--- تست DNS ---"))
	fmt.Println(fa("هر ریزالور A و AAAA می‌گیرد و جوابش با ریزالورهای مطمئن مقایسه می‌شود."))
	resFile := m.askString("فایل ریزالورها", dataPath(m.dataDir, "resolvers.txt"))
	domain := m.askString("دامنه‌ی تست", "example.com")
	// Second (filtered) domain: a neutral first domain (example.com)
	// shows whether the resolver reaches the free internet at all,
	// while a filtered second domain shows whether it filters.
	// Together they separate "cannot reach the internet" from
	// "reaches it but filters". Empty = skip.
	dns2 := m.askString("دامنه‌ی دوم (فیلترشده، خالی = رد شود)", "")
	if m.eof {
		return
	}
	matrix := false
	if !m.matrixAsked {
		matrix = m.askBool("ماتریس کامل پروتکل‌ها (UDP/53 + TCP/53 + DoT/853 + DoH/443) اجرا شود؟ (سنگین و کند؛ پیش‌فرض نه)", false)
		m.matrixAsked = true
		if m.eof {
			return
		}
	}
	extra := false
	if !matrix {
		extra = m.askBool("DoT و DoH هم تست شود؟ (کندتر)", false)
		if m.eof {
			return
		}
	}
	domain, dns2 = normalizeDomain(domain), normalizeDomain(dns2)
	if !validDomain(domain) || (dns2 != "" && !validDomain(dns2)) {
		fmt.Println(fa("دامنه خراب است؛ فقط اسم دامنه را بنویس."))
		return
	}
	ips, bad, err := loadIPList(resFile)
	if err != nil {
		fmt.Println(fa(fileErrText(resFile, err)))
		return
	}
	if len(ips) == 0 {
		fmt.Print(fa(fmt.Sprintf("%s هیچ ریزالور معتبری ندارد.\n", resFile)))
		return
	}
	if bad > 0 {
		fmt.Print(fa(fmt.Sprintf("هشدار: %d خط خراب رد شد\n", bad)))
	}
	checks := len(ips)
	if matrix {
		checks *= 4
	}
	if extra {
		checks *= 3
	}
	if dns2 != "" {
		checks += len(ips) // second-domain pass
	}
	fmt.Print(fa(fmt.Sprintf("%d ریزالور. اسکن کامل کمی طول می‌کشد.\n", len(ips))))
	if !m.sizeOK(checks) {
		return
	}
	qtypes, err := parseQtypes("A,AAAA")
	if err != nil {
		fmt.Print(fa(fmt.Sprintf("نوع رکورد خراب است: %v\n", err)))
		return
	}
	cfg := m.cfg
	cfg.rate = 200
	cfg.out = scanOutName("dns", time.Now())
	opts := resolverSweepOptions{
		domain:   domain,
		dns2:     dns2,
		qtypes:   qtypes,
		controls: strings.Split(defaultControls, ","),
		dot:      extra,
		doh:      extra,
		matrix:   matrix,
	}
	open, all, total := runResolverSweep(ips, opts, cfg)
	finish(open, all, total, cfg)
}

// menuSNIScan: pick an SNI (or the whole list) and target IPs.
func (m *menuState) menuSNIScan() {
	fmt.Println()
	fmt.Println(fa("--- اسکن SNI ---"))
	how := m.askChoice("کدام SNI؟", []string{
		"یک SNI (خودم می‌نویسم)",
		"همه‌ی لیست SNI",
	})
	if how == 0 || m.eof {
		return
	}
	var snis []string
	if how == 2 {
		sniFile := dataPath(m.dataDir, "sni-candidates.txt")
		list, err := loadDomains(sniFile)
		if err != nil {
			fmt.Println(fa(fileErrText(sniFile, err)))
			return
		}
		snis = list
		fmt.Print(fa(fmt.Sprintf("%d نام SNI از %s.\n", len(snis), sniFile)))
	} else {
		name := strings.ToLower(m.askString("نام SNI", "www.google.com"))
		if m.eof {
			return
		}
		if !strings.Contains(name, ".") || strings.ContainsAny(name, " /\\") {
			fmt.Print(fa(fmt.Sprintf("نام SNI درست نیست: %q\n", name)))
			return
		}
		snis = []string{name}
	}
	// The view (Iran/abroad) is asked once, only when a scan needs it.
	if !m.askView() {
		return
	}
	// From inside Iran the default targets are CDN edges, not the
	// 3 fixed IPs: the edges are where SNI-spoofing is actually
	// tested (P0-B). Abroad keeps the old default range.
	cdnChosen := false
	if m.inIran {
		target := m.askChoice("هدف‌ها؟", []string{
			"لبه‌های CDN (data/cdn-ranges.txt)",
			"IP ثابت (1.1.1.1 و 8.8.8.8 و 9.9.9.9)",
		})
		if target == 0 || m.eof {
			return
		}
		cdnChosen = target == 1
	}
	var defTargets string
	if m.inIran {
		// Outbound view: handshake to well-known foreign IPs with this SNI.
		defTargets = "1.1.1.1/32,8.8.8.8/32,9.9.9.9/32"
	} else {
		// Inbound view: test Iran IPs with this SNI (default: one range).
		defTargets = "2.57.3.0/24"
	}
	var ips []string
	if cdnChosen {
		cdnFile := dataPath(m.dataDir, "cdn-ranges.txt")
		maxIPs := m.askInt("چند IP از لبه‌های CDN؟", 100, 1, 100000)
		if m.eof {
			return
		}
		var err error
		ips, err = sampleRanges(cdnFile, maxIPs, true)
		if err != nil {
			fmt.Println(fa(fileErrText(cdnFile, err)))
			return
		}
	} else {
		raw := m.askString("CIDR هدف (با کاما جدا کن)", defTargets)
		if m.eof {
			return
		}
		for _, c := range strings.Split(raw, ",") {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			expanded, err := expandCIDR(c)
			if err != nil {
				fmt.Print(fa(fmt.Sprintf("CIDR خراب است %q: %v\n", c, err)))
				return
			}
			ips = append(ips, expanded...)
			if len(ips) > maxCIDRSize {
				fmt.Print(fa(fmt.Sprintf("رنج خیلی بزرگ است (حداکثر %d IP).\n", maxCIDRSize)))
				return
			}
		}
	}
	if len(ips) == 0 {
		fmt.Println(fa("هیچ IP هدفی نیست."))
		return
	}
	if !m.sizeOK(len(ips) * len(snis)) {
		return
	}
	// Baseline (control) SNI + optional front-check, asked once here.
	// Empty baseline = no SNI in the control handshake; empty Host =
	// no front-check. Both are part of this SNI scan, not new items.
	baseline := m.askString("SNI خنثی برای مقایسه (خالی = بدون SNI)", "")
	host := m.askString("Host برای front-check (خالی = رد شود)", "")
	if m.eof {
		return
	}
	jobs := make([]job, 0, len(ips)*len(snis))
	for _, ip := range ips {
		for _, sni := range snis {
			jobs = append(jobs, job{ip: ip, port: 443, sni: sni})
		}
	}
	fmt.Print(fa(fmt.Sprintf("%d IP × %d SNI = %d بررسی.\n", len(ips), len(snis), len(jobs))))
	cfg := m.cfg
	cfg.out = scanOutName("sni", time.Now())
	sc := sniStagedChecker(cfg.timeout, baseline, host)
	cfg.rankCheck = sc
	open, all, total := runJobs(jobs, cfg, sc)
	finish(open, all, total, cfg)
}

// menuTCPScan: TCP scan — Iran ranges (sampled) or a custom CIDR,
// in one item: first ask which range, then run that scan.
func (m *menuState) menuTCPScan() {
	fmt.Println()
	fmt.Println(fa("--- تست IP ---"))
	if !m.askView() {
		return
	}
	if kind := m.askChoice("نوع تست؟", []string{"TCP ساده (پیش‌فرض)", "مسیرهای باز جامانده (چند پورت و پروتکل)"}); kind == 2 {
		m.menuPathProbe()
		return
	} else if kind == 0 || m.eof {
		return
	}
	options := []string{
		"رنج‌های ایران — نمونه‌ای، نه همه‌ی کشور",
		"CIDR دلخواه — یک رنج که خودم می‌دهم",
		"رنج‌های ایران — اسکن کامل (همه، فقط از سرور خارج)",
		"آی‌پی تمیز Cloudflare — نمونه از همه‌ی رنج‌هایش",
	}
	if m.inIran {
		options = append(options, "IPهای خارج")
	}
	which := m.askChoice("کدام رنج؟", options)
	if which == 0 || m.eof {
		return
	}
	if which == 3 {
		m.menuFullScan()
		return
	}
	var ips []string
	var providers map[string]string
	cleanChosen := which == 4
	if which == 4 {
		maxIPs := m.askInt("چند آی‌پی تمیز نمونه بردارم؟", 200, 1, 100000)
		if m.eof {
			return
		}
		var err error
		ips, err = sampleCleanIPs(maxIPs, 0)
		if err != nil {
			fmt.Println(err)
			return
		}
	} else if which == 5 {
		rangesFile := dataPath(m.dataDir, "foreign-ranges.txt")
		fmt.Println(fa("رنج‌های مهم خارج: گوگل، کلادفلر، آمازون، مایکروسافت، متا، CDNها، ابرها و سرویس‌های بزرگ."))
		fmt.Println(fa("از هر سرویس‌دهنده سهم مساوی و تصادفی برداشته می‌شود؛ در نتیجه می‌گوید IP باز مال کدام سرویس است."))
		if note := foreignRangesAgeNote(rangesFile, time.Now()); note != "" {
			fmt.Println(fa(note))
		}
		maxIPs := m.askInt("چند IP نمونه بردارم؟", 5000, 1, 100000)
		if m.eof {
			return
		}
		var err error
		ips, providers, err = sampleForeignRanges(rangesFile, maxIPs)
		if err != nil {
			fmt.Println(fa(fileErrText(rangesFile, err)))
			return
		}
	} else if which == 1 {
		rangesFile := dataPath(m.dataDir, "iran-ranges.txt")
		fmt.Println(fa("فایل ~۱۰٫۸ میلیون IP دارد. هیچ‌وقت همه را اسکن نمی‌کنیم؛"))
		fmt.Println(fa("از هر رنج سهم مساوی برداشته می‌شود."))
		maxIPs := m.askInt("چند IP نمونه بردارم؟", 1000, 1, 100000)
		// Default yes: random hosts. "No" takes only the two ends of
		// each range (.1 / .254), which are mostly routers/gateways.
		shuffle := m.askBool("آی‌پی‌ها تصادفی انتخاب شوند؟ (خیر = فقط دو سر هر رنج)", true)
		if m.eof {
			return
		}
		var err error
		ips, err = sampleRanges(rangesFile, maxIPs, shuffle)
		if err != nil {
			fmt.Println(fa(fileErrText(rangesFile, err)))
			return
		}
	} else {
		cidr := m.askString("CIDR (مثلاً 1.2.3.0/24 یا 8.8.8.8/32)", "8.8.8.8/32")
		if m.eof {
			return
		}
		var err error
		ips, err = expandCIDR(cidr)
		if err != nil {
			fmt.Print(fa(fmt.Sprintf("CIDR خراب است: %v\n", err)))
			return
		}
	}
	portsStr := m.askString("پورت‌ها (با کاما)", "443")
	if m.eof {
		return
	}
	ports, err := parsePorts(portsStr)
	if err != nil {
		fmt.Print(fa(fmt.Sprintf("پورت خراب است: %v\n", err)))
		return
	}
	if len(ips) == 0 {
		fmt.Println(fa("هیچ IP هدفی نیست."))
		return
	}
	checks := len(ips) * len(ports)
	if cleanChosen {
		checks *= 7 // each clean IP can make up to 7 connections
	}
	if !m.sizeOK(checks) {
		return
	}
	jobs := make([]job, 0, len(ips)*len(ports))
	for _, ip := range ips {
		for _, p := range ports {
			jobs = append(jobs, job{ip: ip, port: p, provider: providers[ip]})
		}
	}
	fmt.Print(fa(fmt.Sprintf("%d IP × %d پورت = %d بررسی.\n", len(ips), len(ports), len(jobs))))
	cfg := m.cfg
	cfg.out = scanOutName("tcp", time.Now())
	check := tcpChecker(cfg.timeout)
	if cleanChosen {
		check = cleanChecker(cfg.timeout)
	}
	cfg.rankCheck = check
	open, all, total := runJobs(jobs, cfg, check)
	finish(open, all, total, cfg)
	// A TCP-open foreign IP is not yet a usable relay. Only the (few)
	// open hits on 443 get the SNI check — the sweep itself stays fast.
	if providers != nil && !cleanChosen {
		m.chainOpenToSNI(open, cfg)
	}
}

// chainOpenToSNI offers the staged SNI check on the open port-443 IPs
// of a foreign TCP scan (feature 3 reused, not a new feature). It only
// touches the open hits, so it adds seconds, not minutes.
func (m *menuState) chainOpenToSNI(open []Result, cfg scanConfig) {
	var hits []Result
	for _, r := range open {
		if r.Port == 443 {
			hits = append(hits, r)
		}
	}
	if len(hits) == 0 || m.eof {
		return
	}
	fmt.Print(fa(fmt.Sprintf("%d IP روی 443 باز است. باز بودن TCP یعنی هنوز رله‌ی قابل استفاده نیست.\n", len(hits))))
	if !m.askBool("روی همین IPهای باز، اسکن SNI هم انجام شود؟", false) || m.eof {
		return
	}
	sni := strings.ToLower(m.askString("نام SNI", "www.google.com"))
	if m.eof {
		return
	}
	if !validDomain(sni) || !strings.Contains(sni, ".") {
		fmt.Print(fa(fmt.Sprintf("نام SNI درست نیست: %q\n", sni)))
		return
	}
	jobs := make([]job, 0, len(hits))
	for _, r := range hits {
		jobs = append(jobs, job{ip: r.IP, port: 443, sni: sni, provider: r.Provider})
	}
	c := cfg
	c.out = scanOutName("sni", time.Now())
	sniCheck := sniStagedChecker(c.timeout, "", "")
	o, a, t := runJobs(jobs, c, func(j job) Result {
		r := sniCheck(j)
		r.Provider = j.provider
		return r
	})
	finish(o, a, t, c)
}

// menuFullScan: the full Iran scan from the menu (P0-A). Asks the view
// (outside server), shows the warning, needs an explicit yes, then
// runs runFullScan. The runner prints the estimate and progress, and
// saves the checkpoint on Ctrl+C; -resume continues it later.
func (m *menuState) menuFullScan() {
	if !m.askView() {
		return
	}
	// The full Iran scan is only for a server OUTSIDE Iran (the menu text
	// says so). From inside Iran it would be a ~10.8M-IP local sweep at
	// 500/s — useless for the outage question and heavy on a phone's
	// battery, data and NAT table — so it is refused, not just warned.
	if m.inIran {
		fmt.Println(fa("اسکن کامل فقط از سرور خارج از ایران است. از داخل ایران، «رنج‌های ایران — نمونه‌ای» را بزن."))
		return
	}
	fmt.Println(fa(fullScanWarning))
	if !m.askBool("ادامه بدهم؟", false) {
		return
	}
	portsStr := m.askString("پورت‌ها (با کاما)", "443")
	seed := m.askInt("seed (0 = تصادفی)", 0, 0, 2147483647)
	resume := m.askBool("از چک‌پوینت ادامه بدهم؟", false)
	tlsVerify := m.askBool("روی 443 باز، TLS هم چک شود؟", false)
	if m.eof {
		return
	}
	ports, err := parsePorts(portsStr)
	if err != nil {
		fmt.Print(fa(fmt.Sprintf("پورت خراب است: %v\n", err)))
		return
	}
	seed64 := int64(seed)
	if seed64 == 0 {
		seed64 = time.Now().UnixNano()
	}
	fmt.Printf("seed=%d\n", seed64)
	cfg := m.cfg
	if resume {
		prefix := strings.TrimSuffix(strings.TrimSpace(m.askString("پیشوند اسکن قبلی (مثلاً results-full-20261206-101500)", "")), ".state.json")
		if prefix == "" || m.eof {
			fmt.Println(fa("پیشوند لازم است."))
			return
		}
		cfg.out = prefix
	} else {
		cfg.out = scanOutName("full", time.Now())
	}
	stats, err := runFullScan(cfg, fullScanOptions{
		RangesFile: dataPath(m.dataDir, "iran-ranges.txt"),
		Seed:       seed64,
		Resume:     resume,
		Ports:      ports,
		TLSVerify:  tlsVerify,
		Confirmed:  true,
		Rate:       defaultFullScanRate,    // 500/s (menu sets no -rate)
		Workers:    defaultFullScanWorkers, // 500 (the full-scan default, not the menu's 100)
		OutPrefix:  cfg.out,
	})
	if err != nil {
		fmt.Print(fa(fmt.Sprintf("اسکن کامل انجام نشد: %v\n", err)))
		return
	}
	if stats.Interrupted {
		fmt.Println(fa("قطع شد؛ برمی‌گردی به منو. ادامه: همان اسکن را با -resume از خط فرمان بده."))
	}
}

// cliValues are the flag values validateCLI looks at.
type cliValues struct {
	sni, sniList, host, baseline, tag, out, dns, dns2, resolvers string
	allRanges, paths, dnsMatrix                                  bool
	repeat                                                       int
}

var safeNameRe = regexp.MustCompile(`^[A-Za-z0-9._\-]+$`)

// selfArgMatches reports whether arg is the program's own path.
// Android/Termux can leave the executable path in argv[1] as well as
// argv[0], in a different form ("./name" vs "/abs/dir/name"), so:
//   - exact match against argv[0] or the resolved executable path;
//   - for a path-shaped argument (contains a separator), basename match;
//   - a bare basename is NOT accepted unless it equals argv[0] exactly
//     (a plain positional equal to the binary name is a real user mistake).
func selfArgMatches(arg, argv0, exePath string) bool {
	if arg == "" {
		return false
	}
	if arg == argv0 || (exePath != "" && arg == exePath) {
		return true
	}
	if !strings.ContainsAny(arg, `/\`) {
		return false
	}
	base := filepath.Base(arg)
	if base == "." || base == ".." || base == "" || base == string(filepath.Separator) {
		return false
	}
	if argv0 != "" && base == filepath.Base(argv0) {
		return true
	}
	return exePath != "" && base == filepath.Base(exePath)
}

// dropSelfArg removes argv[1] when it duplicates the program's own path
// (see selfArgMatches). Only that one leading argument is ever dropped;
// everything else is left for validateCLI. Input is never mutated.
func dropSelfArg(argv []string, argv0, exePath string) []string {
	if len(argv) < 2 || !selfArgMatches(argv[1], argv0, exePath) {
		return argv
	}
	out := make([]string, 0, len(argv)-1)
	out = append(out, argv[0])
	out = append(out, argv[2:]...)
	return out
}

// validateCLI rejects flags that do nothing in the chosen mode, stray
// positional arguments, and unsafe label/path values (B11). Pure function,
// so it is unit-tested without running anything.
func validateCLI(set map[string]bool, nargs int, args []string, v cliValues) error {
	if nargs > 0 {
		return fmt.Errorf("آرگومان اضافی %q: همه‌چیز با فلگ داده می‌شود (مثلاً -cidr 1.2.3.0/24)", args[0])
	}
	if v.sni != "" && v.sniList != "" {
		return fmt.Errorf("-sni و -sni-list را با هم نده")
	}
	sniMode := v.sni != "" || v.sniList != ""
	for _, f := range []string{"host", "sni-baseline"} {
		if set[f] && !sniMode {
			return fmt.Errorf("-%s فقط با -sni یا -sni-list کار می‌کند", f)
		}
	}
	for _, f := range []string{"dot", "doh", "tcp53", "dns2", "dns-matrix"} {
		if set[f] && v.resolvers == "" {
			return fmt.Errorf("-%s فقط همراه -resolvers (تست DNS ریزالورها) کار می‌کند", f)
		}
	}
	for _, f := range []string{"seed", "resume", "tls-verify"} {
		if set[f] && !v.allRanges && !(f == "seed" && set["clean-ips"]) {
			return fmt.Errorf("-%s فقط همراه -all-ranges کار می‌کند", f)
		}
	}
	for _, f := range []string{"paths-ext", "udp", "tcp-ports"} {
		if set[f] && !v.paths {
			return fmt.Errorf("-%s فقط همراه -paths کار می‌کند", f)
		}
	}
	if v.tag != "" && (len(v.tag) > 64 || strings.ContainsAny(v.tag, "\n\r\t\x00")) {
		return fmt.Errorf("-tag نامعتبر است (حداکثر ۶۴ نویسه، بدون خط جدید)")
	}
	if v.out != "" && (len(v.out) > 200 || strings.ContainsRune(v.out, 0) || strings.ContainsAny(v.out, "\n\r")) {
		return fmt.Errorf("-out نامعتبر است")
	}
	if v.host != "" && !validDomain(v.host) {
		return fmt.Errorf("-host یک نام دامنه‌ی معتبر نیست: %q", v.host)
	}
	if v.baseline != "" && !validDomain(v.baseline) {
		return fmt.Errorf("-sni-baseline یک نام دامنه‌ی معتبر نیست: %q", v.baseline)
	}
	for _, d := range []string{v.sni, v.dns, v.dns2} {
		if d != "" && !validDomain(d) {
			return fmt.Errorf("نام دامنه‌ی نامعتبر: %q", d)
		}
	}
	if v.repeat < 1 || v.repeat > 50 {
		return fmt.Errorf("-repeat باید بین 1 و 50 باشد")
	}
	return nil
}

var errConnRefused = syscall.ECONNREFUSED
