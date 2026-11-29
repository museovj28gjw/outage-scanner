// outage-scanner v1 — a fast, simple network scanner.
// Stdlib only, no external dependencies.
//
// What it does:
//   1. TCP mode (default): try to connect to each IP in a CIDR on given ports.
//   2. DNS mode (-dns google.com): send a DNS query to each IP on port 53 (UDP)
//      and record which IPs answer — those are working DNS resolvers.
//   3. SNI mode (-sni example.com): do a TLS handshake on port 443 with the
//      given SNI, and record which IPs complete it.
//
// WARNING: only scan IP ranges you own or are allowed to test.
// Scanning the whole internet or other people's networks without
// permission is not allowed and can get you blocked or in trouble.
package main

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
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
	Mode      string `json:"mode"`  // "tcp", "dns" or "sni"
	Detail    string `json:"detail"` // e.g. DNS answer count, TLS certificate name
}

func main() {
	// --- command-line flags ---
	cidrFlag := flag.String("cidr", "8.8.8.8/32", "CIDR range to scan, e.g. 1.2.3.0/24")
	portsFlag := flag.String("ports", "443,53,80", "comma-separated ports to try in TCP mode")
	workersFlag := flag.Int("workers", 100, "how many IPs to test at the same time")
	timeoutFlag := flag.Duration("timeout", 2*time.Second, "timeout per connection, e.g. 2s")
	dnsFlag := flag.String("dns", "", "DNS mode: domain to ask each resolver, e.g. google.com")
	sniFlag := flag.String("sni", "", "SNI mode: SNI name for TLS handshake on port 443, e.g. example.com")
	flag.Parse()

	// --- pick the mode ---
	mode := "tcp"
	if *dnsFlag != "" {
		mode = "dns"
	} else if *sniFlag != "" {
		mode = "sni"
	}

	// --- expand the CIDR into a list of IPs ---
	ips, err := expandCIDR(*cidrFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad -cidr %q: %v\n", *cidrFlag, err)
		os.Exit(1)
	}
	if len(ips) > 65536 {
		fmt.Fprintf(os.Stderr, "range too big: %d IPs (max 65536). Use a smaller CIDR.\n", len(ips))
		os.Exit(1)
	}

	// --- ports for TCP mode ---
	ports, err := parsePorts(*portsFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad -ports %q: %v\n", *portsFlag, err)
		os.Exit(1)
	}

	fmt.Printf("mode=%s cidr=%s ips=%d workers=%d timeout=%s\n", mode, *cidrFlag, len(ips), *workersFlag, *timeoutFlag)
	if mode == "dns" {
		fmt.Printf("DNS query for: %s\n", *dnsFlag)
	}
	if mode == "sni" {
		fmt.Printf("SNI name: %s (port 443)\n", *sniFlag)
	}

	// --- build the list of jobs ---
	type job struct {
		ip   string
		port int
	}
	jobs := make(chan job)
	results := make(chan Result)

	var wg sync.WaitGroup
	for w := 0; w < *workersFlag; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				var r Result
				switch mode {
				case "dns":
					r = checkDNS(j.ip, *dnsFlag, *timeoutFlag)
				case "sni":
					r = checkSNI(j.ip, *sniFlag, *timeoutFlag)
				default:
					r = checkTCP(j.ip, j.port, *timeoutFlag)
				}
				results <- r
			}
		}()
	}

	// Send all jobs, then close the channel when done.
	go func() {
		for _, ip := range ips {
			if mode == "dns" || mode == "sni" {
				// DNS uses port 53, SNI uses port 443 — one job per IP.
				port := 53
				if mode == "sni" {
					port = 443
				}
				jobs <- job{ip: ip, port: port}
			} else {
				for _, p := range ports {
					jobs <- job{ip: ip, port: p}
				}
			}
		}
		close(jobs)
	}()

	// Collect results in the background.
	go func() {
		wg.Wait()
		close(results)
	}()

	// --- print live results and keep the open ones ---
	var open []Result
	total := 0
	for r := range results {
		total++
		if r.Open {
			open = append(open, r)
			// Live output: show open hosts as soon as we find them.
			fmt.Printf("OPEN  %s:%d  %dms  [%s] %s\n", r.IP, r.Port, r.LatencyMs, r.Mode, r.Detail)
		}
	}

	fmt.Printf("\nDone: %d checks, %d open.\n", total, len(open))

	// --- save open results to results.txt and results.json ---
	if err := saveText("results.txt", open); err != nil {
		fmt.Fprintf(os.Stderr, "cannot write results.txt: %v\n", err)
	}
	if err := saveJSON("results.json", open); err != nil {
		fmt.Fprintf(os.Stderr, "cannot write results.json: %v\n", err)
	}
	fmt.Println("Saved open results to results.txt and results.json")
}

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
	q = append(q, 0x12, 0x34)       // ID
	q = append(q, 0x01, 0x00)       // flags: recursion desired
	q = append(q, 0x00, 0x01)       // QDCOUNT = 1
	q = append(q, 0x00, 0x00)       // ANCOUNT = 0
	q = append(q, 0x00, 0x00)       // NSCOUNT = 0
	q = append(q, 0x00, 0x00)       // ARCOUNT = 0
	for _, label := range strings.Split(domain, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00)             // end of name
	q = append(q, 0x00, 0x01)       // QTYPE = A (1)
	q = append(q, 0x00, 0x01)       // QCLASS = IN (1)
	return q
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
		return Result{IP: ip, Port: 443, Open: false, LatencyMs: lat, Mode: "sni"}
	}
	defer conn.Close()
	detail := ""
	if certs := conn.ConnectionState().PeerCertificates; len(certs) > 0 {
		detail = "cert=" + certs[0].Subject.CommonName
	}
	return Result{IP: ip, Port: 443, Open: true, LatencyMs: lat, Mode: "sni", Detail: detail}
}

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
