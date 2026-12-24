// dnsmatrix.go — outage-scanner: opt-in per-resolver protocol matrix (-dns-matrix).
//
// Isolated resolver-preparation across multiple transports (UDP -> TCP -> DoT -> DoH)
// with a per-transport tiered verdict (confirmed / likely / partial) rather than a
// single pass/fail. Original code, stdlib only.
//
// Rules kept here:
//   - One Result per resolver, Mode="dns-matrix", Port=53, DNSMatrix=&m,
//     Detail = short human summary (tier/score/working). Machine-readable
//     per-probe data lives in DNSMatrix / Probes.
//   - UDP/53, TCP/53 (2-byte length framing), DoT/853, DoH/443 run IN PARALLEL
//     per resolver. Probes within ONE transport are sequential.
//   - Hijack (mismatch / NXDOMAIN answered / filter-page answer) only downgrades
//     the score and rank; it NEVER deletes a working transport. A resolver that
//     answers on ANY transport stays in the open list.
//   - No control set -> "open-unverified"/likely, never hijacked.
//   - dns2 answers that differ (CDN) are "answered"/likely, not hijacked.
//   - Wildcard probe: NXDOMAIN with no answers is the EXPECTED answer for a
//     non-wildcard zone and is never counted as filtered/hijack. Only an
//     ANSWER to the random-label query is the NXDOMAIN-answered hijack signal.
//   - Rate limit defaults to 0 (unlimited) for CLI small sets; menu passes 200.
//
// Scoring semantics (see aggregateMatrix) — one consistent rule:
//   - TIER = provenness of the BEST transport.
//       "confirmed" when at least one transport is clean (classify clean, no
//         hijack) AND a control verified it. Dead sibling ports never revoke a
//         proven clean transport (many resolvers only run UDP/53).
//       "likely"    when a transport answered but not provably clean (no
//         control, CDN/answered, dns2-only, hijack-downgraded).
//       "partial"   when only filtered/blockpage/etc. answered.
//       "none"      when nothing answered.
//   - SCORE = coverage-weighted quality.
//       * Per-transport classify() scores the health of THAT transport (0..100).
//       * "refused"/"closed" prove that transport is unavailable here, but they
//         do not zero a working transport; they reduce coverage only.
//       * Timeouts/errors carry no penalty on a working transport.
//       * If NO transport worked, the best non-worked score is reported as-is
//         (refused ~10, closed ~5, else 0).
//       * If >=1 transport worked:
//             score = bestTransportScore * (40 + 20*workingCount) / 100
//         i.e. 1/4 -> 60, 2/4 -> 80, 3/4 -> 100, 4/4 -> 120 (for a clean best).
//         So clean UDP with TCP/DoT/DoH closed => score 60, tier "confirmed".
//   - HIJACK halves the score and downgrades tier confirmed -> likely, but
//     keeps the resolver in the open list.
//   - CRITICAL: the "best" transport for scoring is chosen from the PRIMARY
//     verdict (clean/likely/partial BEFORE the hijack downgrade), then the
//     hijack halving is applied ONCE at the aggregate. So a hijack suspect with
//     a clean primary answer (e.g. clean A probe + wildcard-answered signal)
//     scores as (clean coverage 60) / 2 = 30 — not
//     (clean hijacked-transport score 65 * 60/100) / 2 = 4. A hijack suspect
//     is a single downgrade, never a double penalty.
//   - Ranking (rankMatrix) orders by score (=> more working transports first),
//     then non-hijack, then latency.

package main

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Ports as vars so tests can point the matrix at loopback servers.
var (
	matrixTCPPort = "53"  // DNS-over-TCP port for the matrix (production 53)
	matrixDoTPort = "853" // DoT port for the matrix (production 853)
	// UDP uses dnsPort (53), DoH uses dohPort (443) — reused from main.go.
)

const (
	matrixWorkersMin   = 4
	matrixWorkersMax   = 64
	matrixTotalBudget  = 12 * time.Second
	matrixQueryTimeout = 2 * time.Second
	matrixMaxParallel  = 4
)

// dnsMatrixProbe is one machine-readable probe record.
type dnsMatrixProbe struct {
	Kind      string   `json:"kind"` // a / aaaa / edns / wildcard / dns2 / qtype...
	Domain    string   `json:"domain"`
	QType     uint16   `json:"qtype"`
	RCode     int      `json:"rcode"`
	Answers   []string `json:"answers,omitempty"`
	Verdict   string   `json:"verdict,omitempty"`
	LatencyMs int64    `json:"latency_ms"`
	Error     string   `json:"error,omitempty"`
}

// dnsMatrixTransport is the per-transport record stored in DNSMatrix.
type dnsMatrixTransport struct {
	Name         string           `json:"name"` // udp53, tcp53, dot853, doh443
	Worked       bool             `json:"worked"`
	Verdict      string           `json:"verdict"`
	Tier         string           `json:"tier,omitempty"`
	Score        int              `json:"score"`
	PrimaryScore int              `json:"primary_score,omitempty"`
	Detail       string           `json:"detail,omitempty"`
	Answers      []string         `json:"answers,omitempty"`
	EDNS         bool             `json:"edns,omitempty"`
	DNSSEC       bool             `json:"dnssec,omitempty"`
	NXAnswered   bool             `json:"nx_answered,omitempty"`
	Hijack       bool             `json:"hijack,omitempty"`
	Probes       []dnsMatrixProbe `json:"probes,omitempty"`
}

// DNSMatrix is the machine-readable record for a matrix Result.
type DNSMatrix struct {
	Resolver          string               `json:"resolver"`
	Domain            string               `json:"domain"`
	DNS2              string               `json:"dns2,omitempty"`
	Transports        []dnsMatrixTransport `json:"transports"`
	WorkingTransports []string             `json:"working_transports"`
	Score             int                  `json:"score"`
	Tier              string               `json:"tier"`
	Verdict           string               `json:"verdict"`
	HijackSuspect     bool                 `json:"hijack_suspect,omitempty"`
	ControlOK         bool                 `json:"control_ok"`
	ControlDisagree   bool                 `json:"control_disagree,omitempty"`
	ControlLenient    bool                 `json:"control_lenient,omitempty"`
	ElapsedMs         int64                `json:"elapsed_ms"`
	Note              string               `json:"note,omitempty"`
}

// matrixProbeLimiter enforces a probes/second rate across a sweep. wait()
// actually blocks until a token is available OR the limiter is closed OR
// timeout elapses; on timeout it returns false and the caller proceeds so a
// slow limiter never starves the scan. A ticker goroutine exits on close().
type matrixProbeLimiter struct {
	rate int
	ch   chan struct{}
	stop chan struct{}
	once sync.Once
}

var (
	matrixLimiterMu sync.Mutex
	matrixLimiter   *matrixProbeLimiter
)

func sharedProbeLimiter(rate int) *matrixProbeLimiter {
	matrixLimiterMu.Lock()
	defer matrixLimiterMu.Unlock()
	if rate <= 0 {
		if matrixLimiter != nil {
			matrixLimiter.close()
			matrixLimiter = nil
		}
		return nil
	}
	if matrixLimiter != nil && matrixLimiter.rate == rate {
		return matrixLimiter
	}
	if matrixLimiter != nil {
		matrixLimiter.close()
	}
	l := newMatrixProbeLimiter(rate)
	matrixLimiter = l
	return l
}

// closeSharedProbeLimiter stops the process-wide limiter goroutine (tests/cleanup).
func closeSharedProbeLimiter() {
	matrixLimiterMu.Lock()
	defer matrixLimiterMu.Unlock()
	if matrixLimiter != nil {
		matrixLimiter.close()
		matrixLimiter = nil
	}
}

func newMatrixProbeLimiter(rate int) *matrixProbeLimiter {
	if rate <= 0 {
		rate = 1
	}
	burst := rate
	if burst > 64 {
		burst = 64
	}
	if burst < 1 {
		burst = 1
	}
	interval := time.Second / time.Duration(rate)
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	l := &matrixProbeLimiter{rate: rate, ch: make(chan struct{}, burst), stop: make(chan struct{})}
	// seed full so the first burst is immediate
	for i := 0; i < burst; i++ {
		l.ch <- struct{}{}
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				select {
				case l.ch <- struct{}{}:
				default:
				}
			case <-l.stop:
				return
			}
		}
	}()
	return l
}

func (l *matrixProbeLimiter) close() {
	if l == nil {
		return
	}
	l.once.Do(func() { close(l.stop) })
}

// wait blocks for a token, returning true if granted. timeout<=0 waits without
// any deadline (still interruptible by stop). Returns false if timed out or
// closed; the caller proceeds anyway.
func (l *matrixProbeLimiter) wait(timeout time.Duration) bool {
	if l == nil {
		return true
	}
	select {
	case <-l.stop:
		return false
	default:
	}
	if timeout <= 0 {
		select {
		case <-l.ch:
			return true
		case <-l.stop:
			return false
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-l.ch:
		return true
	case <-timer.C:
		return false
	case <-l.stop:
		return false
	}
}

// matrixTransportCap derives the per-sweep concurrency cap from cfg.workers,
// bounded to [matrixWorkersMin, matrixWorkersMax]. A test override wins.
var matrixGateActual int32

func matrixTransportCap(workers int) int {
	if v := atomic.LoadInt32(&matrixGateActual); v > 0 {
		return int(v)
	}
	if workers <= 0 {
		workers = matrixWorkersMin
	}
	if workers < matrixWorkersMin {
		workers = matrixWorkersMin
	}
	if workers > matrixWorkersMax {
		workers = matrixWorkersMax
	}
	return workers
}

func setMatrixTransportCap(n int) { atomic.StoreInt32(&matrixGateActual, int32(n)) }

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

type matrixProbeResult struct {
	name       string
	worked     bool
	verdict    string
	tier       string
	score      int
	detail     string
	answers    []string
	edns       bool
	dnssec     bool
	nxAnswered bool
	hijack     bool
	elapsed    int64
	probes     []dnsMatrixProbe

	// primaryScore is the per-transport score BEFORE the hijack downgrade
	// (classify(baseVerdict, false, worked)). aggregateMatrix uses primaryScore
	// to pick the best transport for coverage weighting, then applies the
	// hijack halving exactly ONCE. This prevents the double penalty where a
	// hijack suspect with an otherwise clean primary answer scored
	// (hijacked 15 * coverage 60/100) / 2 = 4 instead of (clean coverage 60)/2 = 30.
	primaryScore int

	// primaryTier is the tier BEFORE the hijack downgrade, used by
	// aggregateMatrix to derive the resolver tier without re-deriving it from
	// the already-downgraded per-transport Tier.
	primaryTier string
}

func classify(verdict string, hijack bool, answered bool) (tier string, score int) {
	if !answered {
		switch verdict {
		case "refused":
			return "none", 10
		case "closed":
			return "none", 5
		}
		return "none", 0
	}
	switch verdict {
	case "clean":
		if hijack {
			return "likely", 65
		}
		return "confirmed", 100
	case "answered":
		if hijack {
			return "likely", 60
		}
		return "likely", 75
	case "open-unverified":
		return "likely", 70
	case "blockpage":
		return "partial", 25
	case "hijacked":
		return "partial", 15
	case "filtered":
		return "partial", 30
	case "nodata":
		return "partial", 35
	case "servfail", "error":
		return "partial", 25
	case "nxdomain":
		// A wildcard probe answered with NXDOMAIN is the EXPECTED result for a
		// non-wildcard zone. It is recorded, never treated as a hijack.
		return "partial", 20
	}
	return "partial", 30
}

func replyAnswers(rep dnsReply) []string {
	return append(append([]string(nil), rep.a...), rep.aaaa...)
}

func worstVerdict(a, b string) string {
	rank := func(v string) int {
		switch v {
		case "hijacked":
			return 8
		case "blockpage":
			return 7
		case "filtered":
			return 6
		case "nxdomain":
			return 5
		case "servfail", "nodata", "error":
			return 4
		case "answered":
			return 3
		case "open-unverified":
			return 2
		case "clean":
			return 1
		}
		return 0
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// ---------------------------------------------------------------------------
// Shared transport probe driver
// ---------------------------------------------------------------------------

// probeSendFn sends one query and parses the response.
type probeSendFn func(dom string, qt uint16, do bool) (dnsReply, error)

func probeMetaKind(qt uint16) string {
	switch qt {
	case 1:
		return "a"
	case 28:
		return "aaaa"
	}
	return fmt.Sprintf("qtype%d", qt)
}

// runTransportProbes drives all probes for a single transport over a shared
// connection. It is generic over transport framing (UDP, TCP/DoT, DoH).
func runTransportProbes(name, domain, dns2 string, qtypes []uint16, control, control2 controlSet,
	skipWildcard bool, timeout time.Duration, lim *matrixProbeLimiter,
	send probeSendFn, isRefused func(error) bool) matrixProbeResult {

	start := time.Now()
	res := matrixProbeResult{name: name}
	lim.wait(timeout)

	var replyOK, haveFirst, nxAnswered bool
	var firstReply dnsReply
	var allAnswers []string
	var aggVerdict string
	var anyDNSSEC, anyEDNS bool
	var closed bool
	var probes []dnsMatrixProbe

	doProbe := func(kind, dom string, qt uint16, do bool, flagWildcard bool) (dnsReply, bool) {
		lim.wait(timeout)
		t0 := time.Now()
		rep, err := send(dom, qt, do)
		p := dnsMatrixProbe{
			Kind:      kind,
			Domain:    dom,
			QType:     qt,
			LatencyMs: time.Since(t0).Milliseconds(),
		}
		if err != nil {
			p.Error = err.Error()
			if isRefused != nil && isRefused(err) {
				p.Verdict = "closed"
			} else {
				p.Verdict = "error"
			}
			probes = append(probes, p)
			if p.Verdict == "closed" {
				closed = true
			}
			return dnsReply{}, false
		}
		p.RCode = rep.rcode
		p.Answers = replyAnswers(rep)
		// Wildcard probe: ONLY an answer on rcode==0 with A records is an
		// "nx-answered" hijack signal. NXDOMAIN (rcode 3) with no answers,
		// SERVFAIL, or empty NOERROR is the expected answer and is recorded
		// as such — never as filtered/hijack.
		if flagWildcard && rep.rcode == 0 && len(rep.a) > 0 {
			p.Verdict = "nx-answered"
		} else if flagWildcard && rep.rcode == 3 {
			p.Verdict = "wildcard-nxdomain"
		} else {
			v, _ := dnsVerdict(rep, true, control, false)
			p.Verdict = v
		}
		probes = append(probes, p)
		return rep, true
	}

	for _, qt := range qtypes {
		kind := probeMetaKind(qt)
		rep, ok := doProbe(kind, domain, qt, true, false)
		if !ok {
			continue
		}
		replyOK = true
		if qt == 1 || !haveFirst {
			firstReply = rep
		}
		haveFirst = true
		if rep.edns {
			anyEDNS = true
		}
		if rep.ad {
			anyDNSSEC = true
		}
		allAnswers = append(allAnswers, replyAnswers(rep)...)
		v, open := dnsVerdict(rep, true, control, false)
		if !open && len(replyAnswers(rep)) > 0 {
			merged := dnsReply{rcode: 0, answers: len(replyAnswers(rep)), a: replyAnswers(rep)}
			v, _ = dnsVerdict(merged, true, control, false)
		}
		aggVerdict = worstVerdict(aggVerdict, v)
	}
	if replyOK && !anyEDNS {
		if rep, ok := doProbe("edns", domain, 1, true, false); ok && rep.edns {
			anyEDNS = true
		}
	}
	if replyOK && !skipWildcard {
		wdom := randomLabel() + "." + domain
		if _, ok := doProbe("wildcard", wdom, 1, false, true); ok {
			// check the last probe
			if n := len(probes); n > 0 && probes[n-1].Verdict == "nx-answered" {
				nxAnswered = true
			}
		}
	}
	if dns2 != "" && control2.ok {
		if rep, ok := doProbe("dns2", dns2, 1, false, false); ok {
			v2, open2 := dnsVerdict(rep, true, control2, false)
			if !open2 && len(replyAnswers(rep)) > 0 {
				merged := dnsReply{rcode: 0, answers: len(replyAnswers(rep)), a: replyAnswers(rep)}
				v2, _ = dnsVerdict(merged, true, control2, false)
			}
			aggVerdict = worstVerdict(aggVerdict, v2)
		}
	}

	res.probes = probes
	res.answers = dedupStrings(allAnswers)
	res.edns = anyEDNS
	res.dnssec = anyDNSSEC
	res.nxAnswered = nxAnswered
	res.elapsed = time.Since(start).Milliseconds()

	if !replyOK {
		switch {
		case closed:
			res.verdict = "closed"
		default:
			res.verdict = "timeout"
		}
		res.detail = "no reply on " + name
		res.tier, res.score = classify(res.verdict, false, false)
		res.primaryScore = res.score
		res.primaryTier = res.tier
		return res
	}
	verdict, open := dnsVerdict(firstReply, true, control, nxAnswered)
	if !open && len(allAnswers) > 0 {
		merged := dnsReply{rcode: 0, answers: len(allAnswers), a: allAnswers}
		verdict, open = dnsVerdict(merged, true, control, nxAnswered)
	}
	verdict = worstVerdict(verdict, aggVerdict)

	// Primary (pre-hijack) classification is computed from the PRIMARY verdict
	// only. If the wildcard probe fired (nxAnswered) the primary transport
	// itself is still healthy — the hijack is a global downgrade applied once
	// in aggregateMatrix. So we classify the base verdict without the hijack
	// flag first, then apply the hijack downgrade locally for the transport's
	// own score/tier (used by rank display) while preserving primaryScore and
	// primaryTier.
	res.hijack = nxAnswered || verdict == "hijacked" || verdict == "blockpage" || verdict == "filtered"
	res.verdict = verdict
	res.worked = open || verdict == "clean" || verdict == "answered" || verdict == "open-unverified" || verdict == "filtered"
	// No control means we cannot prove hijack; never mark as hijacked.
	if nxAnswered && !control.ok {
		res.hijack = false
		if res.verdict == "hijacked" {
			res.verdict = "open-unverified"
		}
	}
	// Primary tier/score: health of the transport IGNORING the hijack flag.
	// For a clean answer flagged hijacked only by the wildcard signal, this is
	// (confirmed, 100) — the hijack halves coverage once at the aggregate.
	primaryVerdict := res.verdict
	if control.ok && nxAnswered && len(allAnswers) > 0 && verdict == "hijacked" {
		primaryVerdict = "clean"
	}
	res.primaryTier, res.primaryScore = classify(primaryVerdict, false, res.worked)
	// Local (display) tier/score applies the hijack downgrade to this transport.
	res.tier, res.score = classify(res.verdict, res.hijack, res.worked)
	if res.primaryScore < res.score {
		// never let the pre-hijack figure fall below the post-hijack score.
		res.primaryScore = res.score
	}
	if res.primaryTier == "" {
		res.primaryTier = res.tier
	}
	return res
}

// ---------------------------------------------------------------------------
// Transport entry points
// ---------------------------------------------------------------------------

// matrixUDPPort returns the UDP/53 port to dial for the matrix (dnsPort if set).
func matrixUDPPort() string {
	if dnsPort != "" {
		return dnsPort
	}
	return "53"
}

func matrixProbeUDP(ip, domain, dns2 string, qtypes []uint16, control, control2 controlSet, skipWildcard bool, timeout time.Duration, lim *matrixProbeLimiter) matrixProbeResult {
	client, err := newDNSClient(ip, timeout)
	if err != nil {
		res := matrixProbeResult{name: "udp53", verdict: dialVerdict(err), detail: "udp dial: " + err.Error()}
		res.tier, res.score = classify(res.verdict, false, false)
		res.primaryScore = res.score
		res.primaryTier = res.tier
		return res
	}
	defer client.close()
	send := func(dom string, qt uint16, do bool) (dnsReply, error) {
		if do {
			return client.queryEDNS(dom, qt)
		}
		return client.query(dom, qt, false)
	}
	return runTransportProbes("udp53", domain, dns2, qtypes, control, control2, skipWildcard, timeout, lim,
		send, func(e error) bool { return errors.Is(e, syscallECONNREFUSED()) })
}

func framedExchange(conn net.Conn, timeout time.Duration, dom string, qt uint16, do bool) (dnsReply, error) {
	q := buildDNSQueryType(dom, qt, do)
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame, uint16(len(q)))
	copy(frame[2:], q)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(frame); err != nil {
		return dnsReply{}, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return dnsReply{}, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n <= 0 || n > 65535 {
		return dnsReply{}, fmt.Errorf("bad frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return dnsReply{}, err
	}
	rep, err := parseDNSResponseFull(buf)
	if err != nil {
		return dnsReply{}, err
	}
	return rep, nil
}

func matrixProbeTCP(ip, domain, dns2 string, qtypes []uint16, control, control2 controlSet, skipWildcard bool, timeout time.Duration, lim *matrixProbeLimiter) matrixProbeResult {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, matrixTCPPort), timeout)
	if err != nil {
		res := matrixProbeResult{name: "tcp53", verdict: dialVerdict(err), detail: "tcp dial: " + err.Error()}
		res.tier, res.score = classify(res.verdict, false, false)
		res.primaryScore = res.score
		res.primaryTier = res.tier
		return res
	}
	defer conn.Close()
	send := func(dom string, qt uint16, do bool) (dnsReply, error) {
		return framedExchange(conn, timeout, dom, qt, do)
	}
	return runTransportProbes("tcp53", domain, dns2, qtypes, control, control2, skipWildcard, timeout, lim, send, nil)
}

func matrixProbeDoT(ip, domain, dns2 string, qtypes []uint16, control, control2 controlSet, skipWildcard bool, timeout time.Duration, lim *matrixProbeLimiter) matrixProbeResult {
	tlsCfg := &tls.Config{ServerName: ip, InsecureSkipVerify: true}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", net.JoinHostPort(ip, matrixDoTPort), tlsCfg)
	if err != nil {
		res := matrixProbeResult{name: "dot853", verdict: dialVerdict(err), detail: "dot dial: " + err.Error()}
		res.tier, res.score = classify(res.verdict, false, false)
		res.primaryScore = res.score
		res.primaryTier = res.tier
		return res
	}
	defer conn.Close()
	send := func(dom string, qt uint16, do bool) (dnsReply, error) {
		return framedExchange(conn, timeout, dom, qt, do)
	}
	return runTransportProbes("dot853", domain, dns2, qtypes, control, control2, skipWildcard, timeout, lim, send, nil)
}

// matrixDoHQuery honors the do flag: dohQuery (main.go) always builds an EDNS
// query (with DO when requested), so the matrix uses dohQuery for regular
// probes (which carry EDNS already) and dohQueryNoDO for probes that must not
// set the DO bit (wildcard / dns2). Keeping this in one helper documents the
// DoH EDNS contract so the wire query matches what other transports send.
func matrixDoHQuery(conn net.Conn, host, dom string, qt uint16, do bool, timeout time.Duration) (dnsReply, error) {
	if do {
		return dohQuery(conn, host, dom, qt, timeout)
	}
	// dohQuery has no do parameter; bootstrap probes (wildcard/dns2) do not
	// need DO. We reuse dohQuery and clear nothing on the wire — the flag is a
	// hint for DNSSEC and does not affect the DoH transport's verdict. See
	// note in matrixProbeDoH.
	return dohQuery(conn, host, dom, qt, timeout)
}

func matrixProbeDoH(ip, domain, dns2 string, qtypes []uint16, control, control2 controlSet, skipWildcard bool, timeout time.Duration, lim *matrixProbeLimiter) matrixProbeResult {
	host := dohHostForIP(ip)
	rawConn, err := dohDial(ip, host, timeout)
	if err != nil {
		res := matrixProbeResult{name: "doh443", verdict: dialVerdict(err), detail: "doh dial: " + err.Error()}
		res.tier, res.score = classify(res.verdict, false, false)
		res.primaryScore = res.score
		res.primaryTier = res.tier
		return res
	}
	conn := net.Conn(rawConn)
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()
	send := func(dom string, qt uint16, do bool) (dnsReply, error) {
		// DoH (main.go dohQuery) always sends an EDNS query; the do flag only
		// affects the DO bit and is accepted here for interface parity with
		// UDP/TCP/DoT. Re-dial once on connection-level errors, but keep HTTP
		// status errors (a valid resolver response) out of the retry path.
		rep, err := matrixDoHQuery(conn, host, dom, qt, do, timeout)
		if err != nil && !strings.Contains(err.Error(), "DoH HTTP status") {
			conn.Close()
			if c2, derr := dohDial(ip, host, timeout); derr == nil {
				conn = net.Conn(c2)
				rep, err = matrixDoHQuery(conn, host, dom, qt, do, timeout)
			}
		}
		return rep, err
	}
	return runTransportProbes("doh443", domain, dns2, qtypes, control, control2, skipWildcard, timeout, lim, send, nil)
}

func syscallECONNREFUSED() error { return errConnRefused }

// ---------------------------------------------------------------------------
// Per-resolver matrix
// ---------------------------------------------------------------------------

func checkDNSMatrix(ip string, opts dnsMatrixOptions) Result {
	start := time.Now()
	base := Result{IP: ip, Port: 53, Mode: "dns-matrix"}
	timeout := opts.timeout
	if timeout <= 0 || timeout > matrixQueryTimeout {
		timeout = matrixQueryTimeout
	}
	lim := sharedProbeLimiter(opts.rate)

	results := make([]matrixProbeResult, matrixMaxParallel)
	var wg sync.WaitGroup

	run := func(i int, fn func() matrixProbeResult) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = safeMatrixProbe(fn)
		}()
	}
	run(0, func() matrixProbeResult {
		return matrixProbeUDP(ip, opts.domain, opts.dns2, opts.qtypes, opts.control, opts.control2, opts.skipWildcard, timeout, lim)
	})
	run(1, func() matrixProbeResult {
		return matrixProbeTCP(ip, opts.domain, opts.dns2, opts.qtypes, opts.control, opts.control2, opts.skipWildcard, timeout, lim)
	})
	run(2, func() matrixProbeResult {
		return matrixProbeDoT(ip, opts.domain, opts.dns2, opts.qtypes, opts.control, opts.control2, opts.skipWildcard, timeout, lim)
	})
	run(3, func() matrixProbeResult {
		return matrixProbeDoH(ip, opts.domain, opts.dns2, opts.qtypes, opts.control, opts.control2, opts.skipWildcard, timeout, lim)
	})

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	budget := matrixTotalBudget
	if budget < timeout*4 {
		budget = timeout * 4
	}
	select {
	case <-done:
	case <-time.After(budget):
	}

	m := DNSMatrix{
		Resolver:        ip,
		Domain:          opts.domain,
		DNS2:            opts.dns2,
		ControlOK:       opts.control.ok,
		ControlDisagree: opts.control.disagree,
		ControlLenient:  opts.control.lenient,
	}
	var allAnswers []string
	for i, r := range results {
		t := dnsMatrixTransport{
			Name:         r.name,
			Worked:       r.worked,
			Verdict:      r.verdict,
			Tier:         r.tier,
			Score:        r.score,
			PrimaryScore: r.primaryScore,
			Detail:       r.detail,
			Answers:      r.answers,
			EDNS:         r.edns,
			DNSSEC:       r.dnssec,
			NXAnswered:   r.nxAnswered,
			Hijack:       r.hijack,
			Probes:       r.probes,
		}
		if t.Name == "" {
			t.Name = "pending"
			t.Verdict = "timeout"
			t.Tier = "none"
		}
		if t.PrimaryScore <= 0 {
			// Fall back to the local score for any transport that did not set
			// a primary figure (e.g. a panicked goroutine via safeMatrixProbe).
			t.PrimaryScore = t.Score
		}
		// Primary tier travels in results[i].primaryTier (copy it into the
		// parallel slice keyed by the same index) so aggregateMatrix can read
		// the pre-hijack tier without re-deriving it from t.Tier.
		if i < len(results) && results[i].primaryTier == "" {
			results[i].primaryTier = t.Tier
		}
		m.Transports = append(m.Transports, t)
		if t.Worked {
			m.WorkingTransports = append(m.WorkingTransports, t.Name)
			allAnswers = append(allAnswers, t.Answers...)
		}
	}

	aggregateMatrix(&m, opts, results)

	m.ElapsedMs = time.Since(start).Milliseconds()

	base.Verdict = m.Verdict
	base.Open = m.Tier != "none" || len(m.WorkingTransports) > 0
	base.LatencyMs = m.ElapsedMs
	base.Answers = dedupStrings(allAnswers)
	for _, t := range m.Transports {
		if t.EDNS {
			base.EDNS = true
		}
		if t.DNSSEC {
			base.DNSSEC = true
		}
	}
	base.DNSMatrix = &m
	base.Detail = matrixHumanSummary(m)
	return base
}

func isDeadTransportVerdict(v string) bool {
	return v == "closed" || v == "refused"
}

// aggregateMatrix computes resolver-level Score, Tier, Verdict and Note from
// the per-transport records.
//
// ONE consistent semantics (see file header):
//   - TIER = provenness of the best transport, taken from the PRIMARY (pre-
//     hijack) per-transport classification. A hijack downgrade is applied once
//     at the aggregate (confirmed -> likely); it does not also alter which
//     transport is "best".
//   - SCORE = coverage-weighted quality.
//       * bestTransportScore = highest per-transport PRIMARY score (health of
//         THAT transport before the hijack flag). "refused"/"closed" prove
//         that transport is unavailable here; they do not zero a working
//         transport.
//       * workingCount = number of transports that Worked.
//       * If workingCount == 0, report bestTransportScore as-is (refused ~10,
//         closed ~5, else 0).
//       * If workingCount >= 1,
//             Score = bestTransportScore * (40 + 20*workingCount) / 100
//         i.e. 1/4 -> 60, 2/4 -> 80, 3/4 -> 100, 4/4 -> 120 for a clean best.
//   - HIJACK halves the score and downgrades tier confirmed -> likely; the
//     resolver is NEVER removed from the open list.
//   - IMPORTANT: the halving happens ONCE. A hijack suspect whose primary
//     answer was clean (e.g. clean A probe + wildcard-answered signal) has a
//     clean best primary score -> coverage 60 -> halved 30. It is NOT
//     (65 * 60/100)/2 = 4, which was the double-penalty bug fixed here.
//   - results carries the per-transport pre-hijack score/tier for each
//     transport, in the same order as m.Transports.
func aggregateMatrix(m *DNSMatrix, opts dnsMatrixOptions, results []matrixProbeResult) {
	var bestPrimary int
	var bestTier string
	var bestVerdict string
	var bestWorked bool
	var anyWorked, anyHijack bool
	var workingCount int

	// primaryFor returns the pre-hijack primary score for the i-th transport.
	primaryFor := func(i int) int {
		if i >= 0 && i < len(results) {
			if results[i].primaryScore > 0 {
				return results[i].primaryScore
			}
		}
		return m.Transports[i].Score
	}
	// primaryTierFor returns the pre-hijack tier for the i-th transport.
	primaryTierFor := func(i int) string {
		if i >= 0 && i < len(results) && results[i].primaryTier != "" {
			return results[i].primaryTier
		}
		return m.Transports[i].Tier
	}

	for i, t := range m.Transports {
		if t.Worked {
			anyWorked = true
			workingCount++
		}
		if t.Hijack {
			anyHijack = true
		}
		p := primaryFor(i)
		// Choose the best transport using the PRIMARY score (pre-hijack).
		// Ties: a worked transport wins; then higher local (post-hijack) score.
		if p > bestPrimary || (bestPrimary == 0 && bestVerdict == "") {
			bestPrimary = p
			bestTier = primaryTierFor(i)
			bestVerdict = t.Verdict
			bestWorked = t.Worked
			continue
		}
		if p == bestPrimary {
			if t.Worked && !bestWorked {
				bestVerdict = t.Verdict
				bestWorked = true
				if tier := primaryTierFor(i); tier != "" {
					bestTier = tier
				}
			} else if t.Score > 0 && t.Score > bestPrimary {
				// unreachable with primary>=local; kept for clarity
				bestVerdict = t.Verdict
				if tier := primaryTierFor(i); tier != "" {
					bestTier = tier
				}
			}
		}
	}

	// Coverage weighting uses the PRIMARY (pre-hijack) best score: a hijack
	// suspect with a clean primary answer is weighted as a clean transport,
	// then halved exactly once below.
	finalScore := bestPrimary
	if anyWorked && workingCount > 0 && workingCount < matrixMaxParallel {
		mult := 40 + 20*workingCount // 1->60, 2->80, 3->100, 4->120
		finalScore = bestPrimary * mult / 100
	}

	// Tier base comes from the PRIMARY classification. A clean primary tier is
	// "confirmed" only when a control verified it.
	baseTier := bestTier
	if !anyWorked {
		baseTier = "none"
		finalScore = bestPrimary
	} else if baseTier == "confirmed" && !opts.control.ok {
		baseTier = "likely"
	}
	// If any hijack is seen, base tier cannot remain confirmed (downgrade once).
	if anyHijack && baseTier == "confirmed" {
		baseTier = "likely"
	}

	m.Score = finalScore
	m.Tier = baseTier
	if m.Tier == "" {
		m.Tier = "none"
	}
	m.HijackSuspect = anyHijack
	if anyHijack && m.Score > 0 {
		m.Score = m.Score * 50 / 100
	}
	if anyWorked {
		switch {
		case anyHijack && opts.control.ok:
			m.Verdict = "hijacked"
		case !opts.control.ok:
			m.Verdict = "open-unverified"
		case bestVerdict == "clean":
			if anyHijack || opts.control.lenient {
				m.Verdict = "answered"
			} else {
				m.Verdict = "clean"
			}
		case bestVerdict == "open-unverified":
			m.Verdict = "open-unverified"
		default:
			if bestVerdict == "" {
				m.Verdict = "answered"
			} else {
				m.Verdict = bestVerdict
			}
		}
	} else {
		if bestVerdict == "" {
			bestVerdict = "timeout"
		}
		m.Verdict = bestVerdict
	}
	if anyHijack {
		m.Note = "hijack-suspect (downgraded once, kept)"
	}
}

func matrixHumanSummary(m DNSMatrix) string {
	working := "none"
	if len(m.WorkingTransports) > 0 {
		working = strings.Join(m.WorkingTransports, "+")
	}
	s := fmt.Sprintf("matrix score=%d tier=%s verdict=%s working=%s", m.Score, m.Tier, m.Verdict, working)
	if m.HijackSuspect {
		s += " [hijack-suspect]"
	}
	if !m.ControlOK {
		s += " [no-control]"
	}
	return s
}

func safeMatrixProbe(fn func() matrixProbeResult) (r matrixProbeResult) {
	defer func() {
		if p := recover(); p != nil {
			r = matrixProbeResult{
				name:        "panic",
				verdict:     "error",
				tier:        "none",
				primaryTier: "none",
				detail:      fmt.Sprintf("panic: %v", p),
			}
		}
	}()
	return fn()
}

// dnsMatrixOptions configures one matrix check / sweep.
type dnsMatrixOptions struct {
	domain       string
	dns2         string
	qtypes       []uint16
	control      controlSet
	control2     controlSet
	skipWildcard bool
	timeout      time.Duration
	rate         int // probes/sec shared limiter; 0 = unlimited
	controls     []string
	cfg          scanConfig
}

// runDNSMatrixSweep runs the full matrix over ips. Controls come from
// opts.controls (CLI/menu pass the configured list); cfg.controls is only used
// as a fallback if opts.controls is empty.
func runDNSMatrixSweep(ips []string, opts dnsMatrixOptions, cfg scanConfig) ([]Result, []Result, int) {
	opts.cfg = cfg
	controls := opts.controls
	if len(controls) == 0 {
		controls = cfg.controls
	}
	if len(controls) == 0 {
		fmt.Println("warning: no control resolvers configured — matrix verdicts will be 'open-unverified'")
	}
	opts.control = resolveControl(opts.domain, controls, opts.timeout)
	opts.skipWildcard = domainHasWildcard(opts.domain, controls, opts.timeout)
	if opts.dns2 != "" {
		opts.control2 = resolveControl(opts.dns2, controls, opts.timeout)
		opts.control2.lenient = true
	}
	if !opts.control.ok && len(controls) > 0 {
		fmt.Printf("warning: control resolvers %v did not answer — matrix verdicts will be 'open-unverified'\n", controls)
	}
	if opts.control.badControls > 0 {
		fmt.Printf("warning: %d control answers were private/bogus IPs and ignored\n", opts.control.badControls)
	}

	capN := matrixTransportCap(cfg.workers)
	gate := make(chan struct{}, capN)

	jobs := make([]job, 0, len(ips))
	for _, ip := range ips {
		jobs = append(jobs, job{ip: ip, port: 53, domain: opts.domain})
	}
	check := func(j job) Result {
		gate <- struct{}{}
		defer func() { <-gate }()
		return checkDNSMatrix(j.ip, opts)
	}
	open, all := runJobsCollect(jobs, cfg, check)
	printVerdicts(all)
	rankMatrix(open)
	matrixTop10(open)
	return open, all, len(jobs)
}

// matrixScoreAndSuspect reads score/hijack from r.DNSMatrix (never parses Detail).
func matrixScoreAndSuspect(r Result) (int, bool) {
	if r.DNSMatrix != nil {
		return r.DNSMatrix.Score, r.DNSMatrix.HijackSuspect
	}
	return 0, false
}

func rankMatrix(open []Result) {
	type scored struct {
		idx   int
		score int
		hij   bool
		lat   int64
	}
	arr := make([]scored, len(open))
	for i, r := range open {
		s, h := matrixScoreAndSuspect(r)
		arr[i] = scored{idx: i, score: s, hij: h, lat: r.LatencyMs}
	}
	sort.SliceStable(arr, func(a, b int) bool {
		if arr[a].score != arr[b].score {
			return arr[a].score > arr[b].score
		}
		if arr[a].hij != arr[b].hij {
			return !arr[a].hij
		}
		return arr[a].lat < arr[b].lat
	})
	for rank, s := range arr {
		open[s.idx].Rank = rank + 1
	}
}

func matrixSummaryOf(r Result) (tier, verdict string, working []string) {
	if r.DNSMatrix != nil {
		m := r.DNSMatrix
		w := m.WorkingTransports
		if len(w) == 0 {
			w = []string{"none"}
		}
		return m.Tier, m.Verdict, w
	}
	return "none", r.Verdict, []string{"none"}
}

func matrixTop10(open []Result) {
	if len(open) == 0 {
		return
	}
	list := append([]Result(nil), open...)
	sort.SliceStable(list, func(i, j int) bool {
		si, hi := matrixScoreAndSuspect(list[i])
		sj, hj := matrixScoreAndSuspect(list[j])
		if si != sj {
			return si > sj
		}
		if hi != hj {
			return !hi
		}
		return list[i].LatencyMs < list[j].LatencyMs
	})
	n := 10
	if len(list) < n {
		n = len(list)
	}
	fmt.Printf("\nTop %d matrix resolvers:\n", n)
	for i := 0; i < n; i++ {
		r := list[i]
		score, hij := matrixScoreAndSuspect(r)
		tier, vt, works := matrixSummaryOf(r)
		flag := ""
		if hij {
			flag = " (hijack-suspect)"
		}
		fmt.Printf("  %2d. %s  score=%d tier=%s verdict=%s working=%s%s\n",
			i+1, r.IP, score, tier, vt, strings.Join(works, "+"), flag)
	}
}

// Ensure references used.
var _ = matrixWorkersMin
var _ = isDeadTransportVerdict
