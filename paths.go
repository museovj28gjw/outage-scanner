package main

// paths.go — "مسیرهای باز جامانده" (leftover open paths): a mode INSIDE
// feature 1 (IP test). For each target IP it probes several ports and
// protocols (TCP, UDP/53 DNS, UDP/443 QUIC Version Negotiation) and says,
// honestly, what answered. UDP silence is "no-answer" (unknown), never
// "closed". Stage 1 is coarse (≤1 IP per /24), stage 2 repeats and
// escalates only the positives.

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type pathProbeSpec struct {
	Proto   string // tcp | udp
	Port    int
	Service string // tls | http | dns | dot | quic | alt
}

func (p pathProbeSpec) key() string { return fmt.Sprintf("%s/%d", p.Proto, p.Port) }

// pathProbeSet returns the probe list. Standard: TCP 443,80,8443,53,853 +
// UDP 53 (DNS) and UDP 443 (QUIC). Extended adds more TCP ports and UDP 853.
func pathProbeSet(extended, udp bool, tcpPorts []int) []pathProbeSpec {
	svc := map[int]string{443: "tls", 80: "http", 8443: "tls", 53: "dns", 853: "dot"}
	ports := tcpPorts
	if len(ports) == 0 {
		ports = []int{443, 80, 8443, 53, 853}
		if extended {
			ports = append(ports, 2053, 2083, 2087, 2096, 8080, 8880, 4443, 9443)
		}
	}
	var out []pathProbeSpec
	for _, p := range ports {
		s := svc[p]
		if s == "" {
			s = "alt"
		}
		out = append(out, pathProbeSpec{"tcp", p, s})
	}
	if udp {
		out = append(out, pathProbeSpec{"udp", 53, "dns"}, pathProbeSpec{"udp", 443, "quic"})
		if extended {
			out = append(out, pathProbeSpec{"udp", 853, "quic"})
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Packets
// ---------------------------------------------------------------------------

// buildQUICVN builds a QUIC long-header packet with a reserved ("grease")
// version, ≥1200 bytes, 8-byte DCID and SCID. A QUIC server must answer
// with a Version Negotiation packet — without any handshake or keys.
func buildQUICVN() (pkt, dcid, scid []byte) {
	dcid = make([]byte, 8)
	scid = make([]byte, 8)
	rnd := make([]byte, 5)
	rand.Read(dcid)
	rand.Read(scid)
	rand.Read(rnd)
	pkt = make([]byte, 1200)
	pkt[0] = 0xC0 | (rnd[0] & 0x0F)
	// reserved version pattern 0x?a?a?a?a
	binary.BigEndian.PutUint32(pkt[1:5], 0x0a0a0a0a|uint32(rnd[1]&0xF0)<<24|uint32(rnd[2]&0xF0)<<16|uint32(rnd[3]&0xF0)<<8|uint32(rnd[4]&0xF0))
	pkt[5] = 8
	copy(pkt[6:14], dcid)
	pkt[14] = 8
	copy(pkt[15:23], scid)
	return
}

// validQUICVN checks a reply really is a Version Negotiation answer to OUR
// packet (so a random UDP reply is not mistaken for QUIC).
func validQUICVN(reply, dcid, scid []byte) bool {
	if len(reply) < 7 || reply[0]&0x80 == 0 {
		return false
	}
	if binary.BigEndian.Uint32(reply[1:5]) != 0 {
		return false
	}
	dl := int(reply[5])
	if len(reply) < 6+dl+1 {
		return false
	}
	rd := reply[6 : 6+dl]
	sl := int(reply[6+dl])
	if len(reply) < 7+dl+sl {
		return false
	}
	rs := reply[7+dl : 7+dl+sl]
	rest := reply[7+dl+sl:]
	if string(rd) != string(scid) || string(rs) != string(dcid) {
		return false
	}
	return len(rest) >= 4 && len(rest)%4 == 0
}

// ---------------------------------------------------------------------------
// Probes (seams for tests)
// ---------------------------------------------------------------------------

var (
	tcpProbeFn = func(ip string, port int, to time.Duration) (string, int64) {
		v, ms := dialTCPFn(ip, port, to)
		return tcpPathVerdict(v), ms
	}
	udpProbeFn = udpProbe
)

func tcpPathVerdict(v string) string {
	switch v {
	case "open":
		return "accepted"
	case "refused":
		return "refused"
	case "unreachable":
		return "unreachable"
	case "local-error":
		return "local-error"
	}
	return "no-answer" // timeout / other
}

// udpProbe sends one probe and returns: answered | icmp-unreachable |
// no-answer | local-error. no-answer means UNKNOWN (filtered, dropped or
// simply a silent server) — never "closed".
func udpProbe(ip string, port int, service string, timeout time.Duration) (string, int64) {
	var payload, dcid, scid []byte
	var dnsID uint16
	if service == "quic" {
		payload, dcid, scid = buildQUICVN()
	} else {
		q := buildDNSQueryType("example.com", 1, false)
		payload = q
		dnsID = binary.BigEndian.Uint16(q[:2])
	}
	var conn net.Conn
	err := retryLocal(func() error {
		var e error
		conn, e = net.DialTimeout("udp", net.JoinHostPort(ip, strconv.Itoa(port)), timeout)
		return e
	})
	if err != nil {
		if isLocalErr(err) {
			return "local-error", 0
		}
		return "unreachable", 0
	}
	defer conn.Close()
	start := time.Now()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(payload); err != nil {
		if isLocalErr(err) {
			return "local-error", 0
		}
		return "no-answer", 0
	}
	buf := make([]byte, 2048)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			ms := time.Since(start).Milliseconds()
			switch {
			case errors.Is(err, errConnRefused):
				return "icmp-unreachable", ms
			case isLocalErr(err):
				return "local-error", ms
			}
			return "no-answer", ms
		}
		r := buf[:n]
		if service == "quic" {
			if validQUICVN(r, dcid, scid) {
				return "answered", time.Since(start).Milliseconds()
			}
			continue // stray datagram: keep waiting until the deadline
		}
		if n >= 12 && binary.BigEndian.Uint16(r[:2]) == dnsID && r[2]&0x80 != 0 {
			return "answered", time.Since(start).Milliseconds()
		}
	}
}

// ---------------------------------------------------------------------------
// Escalation (stage 2): a bare TCP accept proves little; try the real
// protocol on the ports where we can.
// ---------------------------------------------------------------------------

var escalateFn = escalate

func escalate(ip string, sp pathProbeSpec, timeout time.Duration) string {
	if sp.Proto != "tcp" {
		return ""
	}
	switch sp.Service {
	case "tls", "dot":
		o := stagedHandshakePort(ip, sp.Port, "www.example.com", timeout)
		if o.verdict == "tls-ok" || o.verdict == "ok" {
			return "tls-ok"
		}
		return "tls:" + o.verdict
	case "http":
		c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "80"), timeout)
		if err != nil {
			return "http:dial-failed"
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(timeout))
		fmt.Fprintf(c, "HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
		line := make([]byte, 16)
		n, _ := c.Read(line)
		if n >= 5 && string(line[:5]) == "HTTP/" {
			return "http-ok"
		}
		return "http:no-status-line"
	case "dns":
		c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(sp.Port)), timeout)
		if err != nil {
			return "dns-tcp:dial-failed"
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(timeout))
		q := buildDNSQueryType("example.com", 1, false)
		msg := append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)
		c.Write(msg)
		hdr := make([]byte, 4)
		if _, err := readFull(c, hdr); err == nil && hdr[2]&0x80 != 0 {
			return "dns-tcp-ok"
		}
		return "dns-tcp:no-answer"
	}
	return ""
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// ---------------------------------------------------------------------------
// Sampling: ≤1 IP per /24
// ---------------------------------------------------------------------------

// onePer24 keeps the first IP of each /24 (input order), up to max.
func onePer24(ips []string, max int) []string {
	seen := map[string]bool{}
	var out []string
	for _, ip := range ips {
		p := prefixOf(ip)
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, ip)
		if len(out) >= max {
			break
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Records + aggregation
// ---------------------------------------------------------------------------

type probeOutcome struct {
	Proto     string  `json:"proto"`
	Port      int     `json:"port"`
	Service   string  `json:"service"`
	Verdict   string  `json:"verdict"` // last/best verdict
	Tries     int     `json:"tries"`
	Answered  int     `json:"answered"`
	MedianMs  int64   `json:"median_ms"`
	LossPct   float64 `json:"loss_pct"`
	Escalated string  `json:"escalated,omitempty"`
	Confirmed bool    `json:"confirmed"`
	Flaky     bool    `json:"flaky,omitempty"`
}

type pathRecord struct {
	IP        string         `json:"ip"`
	Provider  string         `json:"provider,omitempty"`
	CIDR      string         `json:"cidr"`
	Vantage   string         `json:"vantage,omitempty"`
	TS        string         `json:"ts"`
	Probes    []probeOutcome `json:"probes"`
	Confirmed int            `json:"confirmed_count"`
}

func positiveVerdict(v string) bool { return v == "answered" || v == "accepted" }

// tryRec is one attempt of one probe.
type tryRec struct {
	verdict string
	ms      int64
	esc     string
}

// summarizeProbe turns the attempts of one probe into an outcome:
// confirmed = at least 2 of 3 attempts positive, flaky = exactly 1.
func summarizeProbe(sp pathProbeSpec, tries []tryRec) probeOutcome {
	o := probeOutcome{Proto: sp.Proto, Port: sp.Port, Service: sp.Service, Tries: len(tries)}
	var lat []int64
	for _, t := range tries {
		if positiveVerdict(t.verdict) {
			o.Answered++
			lat = append(lat, t.ms)
		}
		if t.esc != "" {
			o.Escalated = t.esc
		}
	}
	if len(tries) > 0 {
		o.Verdict = tries[len(tries)-1].verdict
		if o.Answered > 0 {
			for _, t := range tries {
				if positiveVerdict(t.verdict) {
					o.Verdict = t.verdict
					break
				}
			}
		}
		o.LossPct = 100 * float64(len(tries)-o.Answered) / float64(len(tries))
	}
	if len(lat) > 0 {
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		o.MedianMs = lat[len(lat)/2]
	}
	o.Confirmed = len(tries) >= 3 && o.Answered >= 2
	o.Flaky = len(tries) >= 3 && o.Answered == 1
	return o
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

const pathTries = 3

// pathChecker is the per-job check for the engine: j.domain carries the
// probe service, j.sni the protocol; j.provider is reused as "escalate" flag.
func pathChecker(timeout time.Duration, escalateOn bool) checker {
	return func(j job) Result {
		r := Result{IP: j.ip, Port: j.port, Mode: "path"}
		var v string
		var ms int64
		if j.sni == "udp" {
			v, ms = udpProbeFn(j.ip, j.port, j.domain, timeout)
		} else {
			v, ms = tcpProbeFn(j.ip, j.port, timeout)
		}
		r.Verdict, r.LatencyMs = v, ms
		r.Open = positiveVerdict(v)
		r.Detail = fmt.Sprintf("%s/%d %s", j.sni, j.port, j.domain)
		if r.Open && escalateOn {
			sp := pathProbeSpec{Proto: j.sni, Port: j.port, Service: j.domain}
			if e := escalateFn(j.ip, sp, timeout); e != "" {
				r.Detail += " " + e
			}
		}
		return r
	}
}

// runPathProbe does stage 1 (one try over all probes), then stage 2
// (two more tries + escalation) for the IPs that answered something.
func runPathProbe(ips []string, providers map[string]string, probes []pathProbeSpec, cfg scanConfig, maxPositives int) []pathRecord {
	chk := pathChecker(cfg.timeout, false)
	var jobs []job
	for _, ip := range ips {
		for _, sp := range probes {
			jobs = append(jobs, job{ip: ip, port: sp.Port, sni: sp.Proto, domain: sp.Service})
		}
	}
	fmt.Print(fa(fmt.Sprintf("مرحله ۱ (درشت): %d IP × %d پروب = %d پروب.\n", len(ips), len(probes), len(jobs))))
	_, all := runJobsCollect(jobs, cfg, chk)
	// runJobsCollect keeps ≤ maxMemVerdicts non-open results in memory; the
	// positives are all in `all`, which is all stage 2 needs.
	tries := map[string]map[string][]tryRec{} // ip → probe key → tries
	add := func(r Result) {
		proto := strings.SplitN(r.Detail, "/", 2)[0]
		k := fmt.Sprintf("%s/%d", proto, r.Port)
		if tries[r.IP] == nil {
			tries[r.IP] = map[string][]tryRec{}
		}
		tries[r.IP][k] = append(tries[r.IP][k], tryRec{verdict: r.Verdict, ms: r.LatencyMs})
	}
	posIP := map[string]bool{}
	for _, r := range all {
		add(r)
		if r.Open {
			posIP[r.IP] = true
		}
	}
	// IPs with only non-positive tries still need a record of their probes
	// for the JSON, but only positives are written below.
	var posList []string
	for _, ip := range ips {
		if posIP[ip] {
			posList = append(posList, ip)
		}
	}
	if len(posList) > maxPositives {
		posList = posList[:maxPositives]
	}
	if len(posList) > 0 && !wasInterrupted() {
		fmt.Print(fa(fmt.Sprintf("مرحله ۲ (تأیید): %d IP جواب داده؛ هر پروبِ مثبت %d بار تکرار و عمیق‌تر بررسی می‌شود.\n", len(posList), pathTries)))
		var j2 []job
		for _, ip := range posList {
			for _, sp := range probes {
				ts := tries[ip][sp.key()]
				if len(ts) > 0 && positiveVerdict(ts[0].verdict) {
					j2 = append(j2, job{ip: ip, port: sp.Port, sni: sp.Proto, domain: sp.Service})
				}
			}
		}
		esc := pathChecker(cfg.timeout, true)
		for pass := 1; pass < pathTries && !wasInterrupted(); pass++ {
			time.Sleep(time.Duration(300+200*pass) * time.Millisecond)
			c := chk
			if pass == 1 {
				c = esc
			}
			_, a2 := runJobsCollect(j2, cfg, c)
			for _, r := range a2 {
				add(r)
				if pass == 1 && r.Open {
					// escalation text rides in Detail after the 3 words
					parts := strings.Fields(r.Detail)
					if len(parts) > 2 {
						k := fmt.Sprintf("%s/%d", strings.SplitN(r.Detail, "/", 2)[0], r.Port)
						ts := tries[r.IP][k]
						ts[len(ts)-1].esc = parts[len(parts)-1]
					}
				}
			}
		}
	}
	ts := time.Now().UTC().Format(time.RFC3339)
	var recs []pathRecord
	for _, ip := range posList {
		rec := pathRecord{IP: ip, Provider: providers[ip], CIDR: prefixOf(ip) + ".0/24", Vantage: cfg.vantage, TS: ts}
		for _, sp := range probes {
			t := tries[ip][sp.key()]
			if len(t) == 0 {
				continue
			}
			o := summarizeProbe(sp, t)
			if o.Confirmed {
				rec.Confirmed++
			}
			rec.Probes = append(rec.Probes, o)
		}
		recs = append(recs, rec)
	}
	sort.SliceStable(recs, func(i, j int) bool { return pathLess(recs[i], recs[j]) })
	return recs
}

func medianOfConfirmed(r pathRecord) (loss float64, med int64) {
	n := 0
	for _, p := range r.Probes {
		if p.Confirmed || p.Flaky {
			loss += p.LossPct
			med += p.MedianMs
			n++
		}
	}
	if n == 0 {
		return 100, 0
	}
	return loss / float64(n), med / int64(n)
}

// pathLess: more confirmed probes first, then lower loss, then lower latency.
func pathLess(a, b pathRecord) bool {
	if a.Confirmed != b.Confirmed {
		return a.Confirmed > b.Confirmed
	}
	la, ma := medianOfConfirmed(a)
	lb, mb := medianOfConfirmed(b)
	if la != lb {
		return la < lb
	}
	return ma < mb
}

// pathControlCheck probes two well-known hosts with the same probe set, so
// the user can tell "this network blocks UDP" from "the target is silent".
func pathControlCheck(probes []pathProbeSpec, timeout time.Duration) map[string]bool {
	res := map[string]bool{}
	for _, ip := range []string{"1.1.1.1", "8.8.8.8"} {
		for _, sp := range probes {
			var v string
			if sp.Proto == "udp" {
				v, _ = udpProbeFn(ip, sp.Port, sp.Service, timeout)
			} else {
				v, _ = tcpProbeFn(ip, sp.Port, timeout)
			}
			if positiveVerdict(v) {
				res[sp.key()] = true
			}
		}
	}
	return res
}

// printPathReport prints the on-screen table, a per-provider summary, the
// honest note, and writes the JSON + best file.
func printPathReport(recs []pathRecord, probes []pathProbeSpec, control map[string]bool, out string) {
	fmt.Println(fa(fmt.Sprintf("\nنتیجه: %d IP حداقل روی یک مسیر جواب داد.", len(recs))))
	var best strings.Builder
	for i, r := range recs {
		if i < 30 {
			var parts []string
			for _, p := range r.Probes {
				tag := "?"
				switch {
				case p.Confirmed:
					tag = "OK"
				case p.Flaky:
					tag = "flaky"
				}
				s := fmt.Sprintf("%s/%d:%s", p.Proto, p.Port, tag)
				if p.Escalated != "" {
					s += "(" + p.Escalated + ")"
				}
				parts = append(parts, s)
			}
			prov := r.Provider
			if prov == "" {
				prov = "-"
			}
			fmt.Printf("%3d. %-15s %-18s %s\n", i+1, r.IP, prov, strings.Join(parts, " "))
		}
		var okp []string
		for _, p := range r.Probes {
			if p.Confirmed {
				okp = append(okp, fmt.Sprintf("%s/%d", p.Proto, p.Port))
			}
		}
		if len(okp) > 0 {
			best.WriteString(r.IP + " " + strings.Join(okp, ",") + "\n")
		}
	}
	// per-provider / combo summary
	prov := map[string]int{}
	combo := map[string]int{}
	for _, r := range recs {
		p := r.Provider
		if p == "" {
			p = "-"
		}
		prov[p]++
		var ks []string
		for _, pr := range r.Probes {
			if pr.Confirmed {
				ks = append(ks, fmt.Sprintf("%s/%d", pr.Proto, pr.Port))
			}
		}
		if len(ks) > 0 {
			combo[strings.Join(ks, "+")]++
		}
	}
	fmt.Println(fa("\nبه تفکیک سرویس‌دهنده:"))
	for _, k := range sortedKeysByCount(prov) {
		fmt.Printf("  %-22s %d\n", k, prov[k])
	}
	fmt.Println(fa("ترکیب مسیرهای تأییدشده:"))
	for i, k := range sortedKeysByCount(combo) {
		if i >= 10 {
			break
		}
		fmt.Printf("  %-40s %d\n", k, combo[k])
	}
	if !control["udp/443"] && !control["udp/53"] {
		fmt.Println(fa("هشدار: پروب کنترل (1.1.1.1 و 8.8.8.8) روی UDP هم جواب نداد؛ احتمالاً شبکه‌ی خودت UDP را می‌بندد و «بی‌جوابی» UDP هیچ چیز ثابت نمی‌کند."))
	}
	fmt.Println(fa("نکته‌ی صادقانه: «بی‌جواب» روی UDP یعنی «نامعلوم» (نه بسته، نه باز). «تأییدشده» یعنی حداقل ۲ از ۳ بار جواب آمد؛ جواب از این شبکه اثبات کارکرد از داخل ایران نیست."))
	if err := saveJSONAny(out+".json", recs); err != nil {
		fmt.Fprint(os.Stderr, fa(fmt.Sprintf("نتوانستم %s را بنویسم: %v\n", out+".json", err)))
	} else {
		fmt.Println(fa(fmt.Sprintf("ذخیره شد: %s.json", out)))
	}
	if best.Len() > 0 {
		if os.WriteFile(out+"-best.txt", []byte(best.String()), 0o644) == nil {
			fmt.Println(fa(fmt.Sprintf("فهرست آماده‌ی کپی: %s-best.txt", out)))
		}
	}
}

func sortedKeysByCount(m map[string]int) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool {
		if m[ks[i]] != m[ks[j]] {
			return m[ks[i]] > m[ks[j]]
		}
		return ks[i] < ks[j]
	})
	return ks
}

func saveJSONAny(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// pathTargets samples targets: foreign provider ranges (plus the optional
// data/datacenter-ranges.txt, when present), Iran ranges, or custom CIDRs.
// Result: ≤1 IP per /24, at most `want` IPs.
func pathTargets(kind, dataDir, custom string, want int) ([]string, map[string]string, error) {
	prov := map[string]string{}
	var raw []string
	switch kind {
	case "foreign":
		f := dataPath(dataDir, "foreign-ranges.txt")
		ips, p, err := sampleForeignRanges(f, want*3)
		if err != nil {
			return nil, nil, err
		}
		raw = ips
		for k, v := range p {
			prov[k] = v
		}
		dc := dataPath(dataDir, "datacenter-ranges.txt")
		if _, err := os.Stat(dc); err == nil && fileHasProviderSections(dc) {
			if ips2, p2, err := sampleForeignRanges(dc, want*3); err == nil {
				raw = append(raw, ips2...)
				for k, v := range p2 {
					prov[k] = v
				}
			}
		}
	case "iran":
		ips, err := sampleRanges(dataPath(dataDir, "iran-ranges.txt"), want*3, true)
		if err != nil {
			return nil, nil, err
		}
		raw = ips
	default:
		for _, c := range strings.Split(normalizeInput(custom), ",") {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			ips, err := expandCIDR(c)
			if err != nil {
				return nil, nil, fmt.Errorf("CIDR خراب: %q (%v)", c, err)
			}
			raw = append(raw, ips...)
		}
	}
	return onePer24(raw, want), prov, nil
}

func (m *menuState) menuPathProbe() {
	lim := currentLimits()
	which := m.askChoice("هدف مسیرها؟", []string{
		"رنج‌های خارج (سرویس‌دهنده‌ها و دیتاسنترها)",
		"رنج‌های ایران (از سرور خارج)",
		"CIDR دلخواه (با کاما چندتا)",
	})
	if which == 0 || m.eof {
		return
	}
	custom := ""
	kind := []string{"", "foreign", "iran", "custom"}[which]
	if kind == "custom" {
		custom = m.askString("CIDRها (با کاما)", "1.1.1.0/24")
		if m.eof {
			return
		}
	}
	def := 3000
	if isTermux() {
		def = 600
	}
	want := m.askInt("حداکثر چند IP (حداکثر یکی از هر /24)؟", def, 1, 20000)
	ext := m.askBool("گسترده؟ (پورت‌ها و پروتکل‌های بیشتر؛ کندتر)", false)
	if m.eof {
		return
	}
	ips, prov, err := pathTargets(kind, m.dataDir, custom, want)
	if err != nil {
		fmt.Println(fa(fmt.Sprintf("خطا: %v", err)))
		return
	}
	if len(ips) == 0 {
		fmt.Println(fa("هیچ IP هدفی نیست."))
		return
	}
	cfg := m.cfg
	cfg.out = scanOutName("paths", time.Now())
	cfg.rate = lim.Rate
	if !ext {
		cfg.rate = lim.Rate
	}
	m.runPaths(ips, prov, cfg, ext, true)
}

func (m *menuState) runPaths(ips []string, prov map[string]string, cfg scanConfig, ext, udp bool) {
	runPathsCommon(ips, prov, cfg, ext, udp, nil)
}

func runPathsCommon(ips []string, prov map[string]string, cfg scanConfig, ext, udp bool, tcpPorts []int) {
	probes := pathProbeSet(ext, udp, tcpPorts)
	n := len(ips) * len(probes)
	rate := cfg.rate
	if rate <= 0 {
		rate = currentLimits().Rate
	}
	fmt.Print(fa(fmt.Sprintf("تعداد پروب مرحله‌ی اول: %d؛ زمان تقریبی: %s (نرخ %d در ثانیه) + مرحله‌ی تأیید.\n", n, formatFullScanDuration(time.Duration(n/rate+1)*time.Second), rate)))
	fmt.Println(fa("بررسی خودکار کنترل (1.1.1.1 و 8.8.8.8)…"))
	control := pathControlCheck(probes, cfg.timeout)
	cap := 300
	recs := runPathProbe(ips, prov, probes, cfg, cap)
	if wasInterrupted() {
		fmt.Println(fa("قطع شد؛ نتیجه‌ی بخش انجام‌شده (ناقص) ذخیره می‌شود."))
	}
	printPathReport(recs, probes, control, cfg.out)
}
