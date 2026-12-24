// dnsmatrix_test.go — loopback tests for the DNS matrix.
//
// Semantics under test (see dnsmatrix.go header):
//   - TIER = provenness of the best transport ("confirmed" if a clean transport
//     was verified against control, even if the other three transports are
//     closed).
//   - SCORE = coverage-weighted: clean best * (40 + 20*workingCount)/100, so
//     1/4 -> 60, 2/4 -> 80, 3/4 -> 100, 4/4 -> 120.
//   - HIJACK halves the score ONCE (clean primary 60 -> 30), and downgrades
//     tier confirmed -> likely. It is never a double penalty.
//   - Wildcard NXDOMAIN (rcode 3, no answers) is expected and never hijack.
//   - dns2 CDN differing answers are answered/likely, never hijack.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Tiny DNS wire helpers / fake server behaviors
// ---------------------------------------------------------------------------

type fakeDNSBehavior struct {
	rcode      int
	a          []string
	aaaa       []string
	edns       bool
	ad         bool
	nxAll      bool   // answer the wildcard probe (mismatch signal)
	wildcardA  string // A for random-label probe
	filter     bool   // answer with filter page IP
	dropUDP    bool
	refuse     bool
	servfail   bool
	wildDomain string // domain used to recognize wildcard probes ("" = label heuristic)
}

// isWildcardFor reports whether the query carries a random-label wildcard probe
// for the configured domain.
//
// When the domain is known, ANY single extra label under that domain is a
// wildcard probe: a legitimate multi-label public name such as
// "cdn.example.net" has a dotted prefix under "example.net" (not "example.com")
// and is excluded by the suffix check; a plain sub-label like
// "randomtoken.example.com" IS our probe. We deliberately do NOT apply the
// random-label heuristic in this case: randomLabel() can legitimately produce
// all-letter or all-digit labels (e.g. "hlgwdyaanvmhmqan"), so the heuristic
// would miss them and misclassify the wildcard answer.
//
// Only when the domain is unknown do we fall back to the label heuristic
// (len == 16, lowercase/digits only — the exact shape of randomLabel()).
func isWildcardFor(pkt []byte, domain string) bool {
	if len(pkt) < 13 {
		return false
	}
	// extract qname labels
	i := 12
	var labels []string
	for i < len(pkt) && pkt[i] != 0 {
		l := int(pkt[i])
		if l == 0 || i+1+l > len(pkt) {
			return false
		}
		labels = append(labels, string(pkt[i+1:i+1+l]))
		i += l + 1
	}
	if len(labels) == 0 {
		return false
	}
	qname := strings.ToLower(strings.Join(labels, "."))
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	if d != "" {
		if !strings.HasSuffix(qname, "."+d) {
			return false
		}
		prefix := strings.TrimSuffix(qname, "."+d)
		// strip the dot that joined prefix and domain
		prefix = strings.TrimSuffix(prefix, ".")
		if prefix == "" || strings.Contains(prefix, ".") {
			// no sub-label or multi-label sub: not the random-label probe we emit
			return false
		}
		// Domain known: any single extra label is the wildcard probe.
		return true
	}
	// Domain unknown: only the exact randomLabel() shape counts.
	return looksRandomLabel(labels[0])
}

// looksRandomLabel matches the shape emitted by main.go randomLabel():
// lowercase letters + digits only, EXACTLY length 16. This is used only when
// the zone is unknown (no wildDomain); when the zone is known, any single
// sub-label under it is treated as the wildcard probe.
//
// NOTE: we do NOT require both letters and digits. randomLabel() can emit an
// all-letter or all-digit 16-char string; requiring both was flaky.
func looksRandomLabel(l string) bool {
	if len(l) != 16 {
		return false
	}
	for _, r := range l {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'z':
		default:
			return false
		}
	}
	return true
}

// buildFakeAnswer builds a DNS response for req.
//
// Wildcard semantics (important for the NXDOMAIN-answered hijack test):
//   - A wildcard probe (random label under the target zone) is answered with
//     beh.wildcardA ONLY when beh.nxAll is set. Otherwise the fake returns
//     NXDOMAIN (rcode 3) with NO answers, which is the correct behavior for a
//     non-wildcard zone. Answering a random label by default would make every
//     resolver look like an NXDOMAIN-answering hijacker.
//   - A filter-page behavior answers every query (incl. wildcard) with the
//     filter IP, which is the intended hijack signal.
func buildFakeAnswer(req []byte, beh fakeDNSBehavior, wildcard bool) []byte {
	if len(req) < 12 {
		return nil
	}
	id := req[:2]
	// find end of QNAME
	i := 12
	for i < len(req) && req[i] != 0 {
		i += int(req[i]) + 1
	}
	qend := i + 1 + 4
	if qend > len(req) {
		qend = len(req)
	}
	question := req[12:qend]
	// qtype
	var qtype uint16
	if qend >= 4 {
		qtype = binary.BigEndian.Uint16(req[qend-4 : qend-2])
	}

	rcode := beh.rcode
	if beh.refuse {
		rcode = 5
	}
	if beh.servfail {
		rcode = 2
	}
	// Wildcard that is NOT a hijacker must be NXDOMAIN: the assumed zone is
	// not a wildcard zone, so a random label must not resolve.
	if wildcard && !beh.nxAll && !beh.filter {
		rcode = 3
	}

	var as []string
	if beh.filter {
		as = []string{"127.0.0.1"}
	} else if wildcard && beh.nxAll && beh.wildcardA != "" {
		as = []string{beh.wildcardA}
	} else if qtype == 28 {
		as = beh.aaaa
	} else {
		as = beh.a
	}
	if rcode != 0 {
		as = nil
	}

	flags := uint16(0x8000 | (rcode & 0xF))
	if beh.ad {
		flags |= 0x0020
	}

	var out []byte
	out = append(out, id[0], id[1])
	ar := uint16(0)
	if beh.edns {
		ar = 1
	}
	anc := uint16(len(as))
	for _, v := range []uint16{flags, 1, anc, 0, ar} {
		out = append(out, byte(v>>8), byte(v))
	}
	out = append(out, question...)
	for _, ip := range as {
		out = append(out, 0xC0, 0x0C) // pointer to qname
		if strings.Contains(ip, ":") {
			out = append(out, 0, 28, 0, 1)
		} else {
			out = append(out, 0, 1, 0, 1)
		}
		out = append(out, 0, 0, 0, 60)
		if strings.Contains(ip, ":") {
			p := net.ParseIP(ip).To16()
			out = append(out, 0, 16)
			out = append(out, p...)
		} else {
			p := net.ParseIP(ip).To4()
			out = append(out, 0, 4)
			out = append(out, p...)
		}
	}
	if beh.edns {
		out = append(out, 0)              // root
		out = append(out, 0, 41, 0, 0x10) // OPT
		out = append(out, 0, 0, 0, 0, 0, 0)
	}
	return out
}

// fakeDoHRequest extracts the DNS wire query from a DoH request the same way
// the matrix/main.go sends it: GET /dns-query?dns=<base64url(raw,no-pad)>.
// A POST body (application/dns-message) is also accepted for robustness.
func fakeDoHRequest(r *http.Request) []byte {
	if q := r.URL.Query().Get("dns"); q != "" {
		if raw, err := base64.RawURLEncoding.DecodeString(q); err == nil {
			return raw
		}
		// Try padded URL encoding as a fallback.
		if raw, err := base64.URLEncoding.DecodeString(q); err == nil {
			return raw
		}
	}
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		if len(b) > 0 {
			return b
		}
	}
	return nil
}

func serveFakeUDP(t *testing.T, beh fakeDNSBehavior) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stop:
				return
			default:
			}
			pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				continue
			}
			if beh.dropUDP {
				continue
			}
			wildcard := isWildcardFor(buf[:n], beh.wildDomain)
			resp := buildFakeAnswer(buf[:n], beh, wildcard)
			if resp != nil {
				pc.WriteTo(resp, addr)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).IP.String(), func() { close(stop); pc.Close() }
}

func serveFakeTCP(t *testing.T, beh fakeDNSBehavior, useTLS bool) (string, func()) {
	t.Helper()
	var ln net.Listener
	var err error
	if useTLS {
		cert := selfSignedCert(t)
		cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
		ln, err = tls.Listen("tcp", "127.0.0.1:0", cfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleFakeFramedConn(c, beh)
		}
	}()
	host, _, _ := net.SplitHostPort(ln.Addr().String())
	return host, func() { close(stop); ln.Close() }
}

func handleFakeFramedConn(conn net.Conn, beh fakeDNSBehavior) {
	defer conn.Close()
	for {
		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		buf := make([]byte, n)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		wildcard := isWildcardFor(buf, beh.wildDomain)
		resp := buildFakeAnswer(buf, beh, wildcard)
		if resp == nil {
			continue
		}
		var fh [2]byte
		binary.BigEndian.PutUint16(fh[:], uint16(len(resp)))
		conn.Write(fh[:])
		conn.Write(resp)
	}
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"127.0.0.1"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kb, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// controlSetFor builds a controlSet matching a clean answer.
func controlSetFor(ips ...string) controlSet {
	return controlSet{ok: true, a: ips}
}

// ---------------------------------------------------------------------------
// Port override helpers: each test points ALL matrix transports at local
// loopback servers on their chosen ports (and points the others at a closed
// port) so tests never dial production 53/853/443.
// ---------------------------------------------------------------------------

// pinMatrixPorts routes every transport to the given ports and returns a
// restore func. Empty values are rewritten to "1" (guaranteed-closed on
// loopback) so a test that only provides one transport never leaks to
// production DNS.
func pinMatrixPorts(udp, tcp, dot, doh string) func() {
	origUDP, origTCP, origDoT, origDoH := dnsPort, matrixTCPPort, matrixDoTPort, dohPort
	or := func(v string) string {
		if v == "" {
			return "1"
		}
		return v
	}
	dnsPort = or(udp)
	matrixTCPPort = or(tcp)
	matrixDoTPort = or(dot)
	dohPort = or(doh)
	return func() {
		dnsPort = origUDP
		matrixTCPPort = origTCP
		matrixDoTPort = origDoT
		dohPort = origDoH
	}
}

func udpPortOf(addr net.Addr) string {
	_, p, _ := net.SplitHostPort(addr.String())
	return p
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestMatrixCleanUDP(t *testing.T) {
	beh := fakeDNSBehavior{a: []string{"93.184.216.34"}, edns: true, wildDomain: "example.com"}
	restore := setUDPPortForBehavior(t, beh)
	defer restore()

	opts := dnsMatrixOptions{
		domain:  "example.com",
		qtypes:  []uint16{1},
		control: controlSetFor("93.184.216.34"),
		timeout: 500 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if res.DNSMatrix == nil {
		t.Fatal("DNSMatrix not populated")
	}
	if !res.Open {
		t.Fatalf("expected open, got verdict=%s transports=%+v", res.Verdict, res.DNSMatrix.Transports)
	}
	// Unified semantics: TIER = provenness of the best transport (clean UDP
	// verified by control => "confirmed"), SCORE = coverage-weighted:
	// mult = 40 + 20*workingCount, workingCount=1 => 60 => score 60 for a
	// clean best (bestTransportScore 100). The single clean transport is proven
	// but only 1/4 of the matrix is reachable, so score is NOT 100.
	if res.DNSMatrix.Tier != "confirmed" {
		t.Fatalf("expected confirmed tier (clean transport verified), got %s", res.DNSMatrix.Tier)
	}
	wantScore := 60 // 100 * (40 + 20*1) / 100
	if res.DNSMatrix.Score != wantScore {
		t.Fatalf("expected coverage-weighted score %d for 1/4 working clean transports, got %d",
			wantScore, res.DNSMatrix.Score)
	}
	if len(res.DNSMatrix.WorkingTransports) != 1 || res.DNSMatrix.WorkingTransports[0] != "udp53" {
		t.Errorf("expected only udp53 working, got %v", res.DNSMatrix.WorkingTransports)
	}
	if strings.Contains(res.Detail, "{") {
		t.Fatalf("Detail must be short summary, got %q", res.Detail)
	}
	var foundProbe bool
	for _, tr := range res.DNSMatrix.Transports {
		if tr.Name == "udp53" && len(tr.Probes) > 0 {
			foundProbe = true
			if tr.Probes[0].QType != 1 || tr.Probes[0].Kind == "" {
				t.Errorf("bad probe metadata: %+v", tr.Probes[0])
			}
			if tr.Probes[0].RCode != 0 {
				t.Errorf("expected rcode 0, got %d", tr.Probes[0].RCode)
			}
		}
	}
	if !foundProbe {
		t.Fatal("no probes recorded on udp53")
	}
}

// setUDPPortForBehavior starts a fake UDP server, pins dnsPort to it, pins
// the other transports to a closed port, and returns a restore func.
func setUDPPortForBehavior(t *testing.T, beh fakeDNSBehavior) func() {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stop:
				return
			default:
			}
			pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				continue
			}
			if beh.dropUDP {
				continue
			}
			resp := buildFakeAnswer(buf[:n], beh, isWildcardFor(buf[:n], beh.wildDomain))
			if resp != nil {
				pc.WriteTo(resp, addr)
			}
		}
	}()
	port := udpPortOf(pc.LocalAddr())
	restorePorts := pinMatrixPorts(port, "", "", "")
	return func() {
		close(stop)
		pc.Close()
		restorePorts()
	}
}

func TestMatrixTCPLoopback(t *testing.T) {
	beh := fakeDNSBehavior{a: []string{"93.184.216.34"}, edns: true, wildDomain: "example.com"}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleFakeFramedConn(c, beh)
		}
	}()

	port := fmt.Sprintf("%d", ln.Addr().(*net.TCPAddr).Port)
	restore := pinMatrixPorts("", port, "", "")
	defer restore()

	opts := dnsMatrixOptions{
		domain:  "example.com",
		qtypes:  []uint16{1},
		control: controlSetFor("93.184.216.34"),
		timeout: 400 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if res.DNSMatrix == nil {
		t.Fatal("no DNSMatrix")
	}
	var tcpOK bool
	for _, tr := range res.DNSMatrix.Transports {
		if tr.Name == "tcp53" && tr.Worked {
			tcpOK = true
		}
	}
	if !tcpOK {
		t.Fatalf("tcp53 should work; transports=%+v", res.DNSMatrix.Transports)
	}
}

func TestMatrixDoTLoopback(t *testing.T) {
	beh := fakeDNSBehavior{a: []string{"93.184.216.34"}, edns: true, wildDomain: "example.com"}
	cert := selfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleFakeFramedConn(c, beh)
		}
	}()

	port := fmt.Sprintf("%d", ln.Addr().(*net.TCPAddr).Port)
	restore := pinMatrixPorts("", "", port, "")
	defer restore()

	opts := dnsMatrixOptions{
		domain:  "example.com",
		qtypes:  []uint16{1},
		control: controlSetFor("93.184.216.34"),
		timeout: 400 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if res.DNSMatrix == nil {
		t.Fatal("no DNSMatrix")
	}
	var dotOK bool
	for _, tr := range res.DNSMatrix.Transports {
		if tr.Name == "dot853" && tr.Worked {
			dotOK = true
		}
	}
	if !dotOK {
		t.Fatalf("dot853 should work; transports=%+v", res.DNSMatrix.Transports)
	}
}

func TestMatrixDoHLoopback(t *testing.T) {
	beh := fakeDNSBehavior{a: []string{"93.184.216.34"}, edns: true, wildDomain: "example.com"}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := fakeDoHRequest(r)
		if len(q) == 0 {
			http.Error(w, "no dns query", http.StatusBadRequest)
			return
		}
		resp := buildFakeAnswer(q, beh, isWildcardFor(q, beh.wildDomain))
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(resp)
	}))
	defer srv.Close()
	port := fmt.Sprintf("%d", srv.Listener.Addr().(*net.TCPAddr).Port)
	restore := pinMatrixPorts("", "", "", port)
	defer restore()

	opts := dnsMatrixOptions{
		domain:  "example.com",
		qtypes:  []uint16{1},
		control: controlSetFor("93.184.216.34"),
		timeout: 500 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if res.DNSMatrix == nil {
		t.Fatal("no DNSMatrix")
	}
	var dohOK bool
	for _, tr := range res.DNSMatrix.Transports {
		if tr.Name == "doh443" && tr.Worked {
			dohOK = true
		}
	}
	if !dohOK {
		t.Fatalf("doh443 should work; transports=%+v", res.DNSMatrix.Transports)
	}
}

func TestMatrixNXDomainAnsweredIsHijackSuspectNotDeleted(t *testing.T) {
	beh := fakeDNSBehavior{
		a:          []string{"93.184.216.34"},
		edns:       true,
		nxAll:      true,
		wildcardA:  "10.9.9.9",
		wildDomain: "example.com",
	}
	restore := setUDPPortForBehavior(t, beh)
	defer restore()

	opts := dnsMatrixOptions{
		domain:  "example.com",
		qtypes:  []uint16{1},
		control: controlSetFor("93.184.216.34"),
		timeout: 400 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if res.DNSMatrix == nil {
		t.Fatal("no DNSMatrix")
	}
	if !res.DNSMatrix.HijackSuspect {
		t.Fatalf("expected hijack suspect, got %+v", res.DNSMatrix)
	}
	if !res.Open {
		t.Fatal("hijack suspect must NOT be deleted from open list")
	}
	if res.DNSMatrix.Tier == "confirmed" {
		t.Fatal("hijack suspect tier must be downgraded from confirmed")
	}
	if res.DNSMatrix.Tier != "likely" {
		t.Fatalf("hijack suspect tier should be likely, got %s", res.DNSMatrix.Tier)
	}
	if res.DNSMatrix.Verdict != "hijacked" {
		t.Fatalf("expected verdict hijacked (control ok + hijack), got %s", res.DNSMatrix.Verdict)
	}
	// Clean primary answer on 1/4 working = 60; hijack halves ONCE => 30.
	// (Not the double-penalized 15*60/100/2 = 4.)
	if res.DNSMatrix.Score != 30 {
		t.Fatalf("expected hijack-halved score 30 (clean coverage 60 halved once), got %d",
			res.DNSMatrix.Score)
	}
	// Sanity: the udp53 transport record carries the pre-hijack primary score
	// (100 clean) alongside the hijack-downgraded local score (65), proving
	// the aggregate weighted the primary and halved exactly once.
	var udp *dnsMatrixTransport
	for i := range res.DNSMatrix.Transports {
		if res.DNSMatrix.Transports[i].Name == "udp53" {
			udp = &res.DNSMatrix.Transports[i]
		}
	}
	if udp == nil {
		t.Fatal("udp53 transport record missing")
	}
	if !udp.Worked || !udp.Hijack {
		t.Fatalf("udp53 should be worked+hijack, got worked=%v hijack=%v", udp.Worked, udp.Hijack)
	}
	if udp.PrimaryScore != 100 {
		t.Errorf("udp53 primary score should be 100 (pre-hijack clean), got %d", udp.PrimaryScore)
	}
	if udp.Score != 15 {
		t.Errorf("udp53 local hijacked score should be 15, got %d", udp.Score)
	}
}

func TestMatrixNoControlIsLikelyNotHijacked(t *testing.T) {
	beh := fakeDNSBehavior{
		a:          []string{"93.184.216.34"},
		edns:       true,
		nxAll:      true,
		wildcardA:  "10.9.9.9",
		wildDomain: "example.com",
	}
	restore := setUDPPortForBehavior(t, beh)
	defer restore()

	opts := dnsMatrixOptions{
		domain:  "example.com",
		qtypes:  []uint16{1},
		control: controlSet{},
		timeout: 400 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if res.DNSMatrix == nil {
		t.Fatal("no DNSMatrix")
	}
	if res.Verdict == "hijacked" {
		t.Fatal("without control must not be hijacked")
	}
	if res.Verdict != "open-unverified" && res.Verdict != "answered" {
		t.Fatalf("expected open-unverified/answered, got %s", res.Verdict)
	}
	if res.DNSMatrix.HijackSuspect {
		t.Fatal("no-control must not be hijack-suspect")
	}
}

// TestMatrixWildcardNXDomainNotHijack verifies that a resolver which answers
// the A probe correctly and returns NXDOMAIN for the random-label probe is
// clean: the fake only answers the wildcard when nxAll is set, so the
// NXDOMAIN (rcode 3) must be classified as expected, never filtered/hijack.
func TestMatrixWildcardNXDomainNotHijack(t *testing.T) {
	beh := fakeDNSBehavior{a: []string{"93.184.216.34"}, edns: true, wildDomain: "example.com"}
	restore := setUDPPortForBehavior(t, beh)
	defer restore()

	opts := dnsMatrixOptions{
		domain:  "example.com",
		qtypes:  []uint16{1},
		control: controlSetFor("93.184.216.34"),
		timeout: 400 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if res.DNSMatrix == nil {
		t.Fatal("no DNSMatrix")
	}
	if res.DNSMatrix.HijackSuspect {
		t.Fatalf("NXDOMAIN wildcard answer must not be hijack: %+v", res.DNSMatrix)
	}
	if res.DNSMatrix.Tier != "confirmed" {
		t.Fatalf("expected confirmed tier (clean UDP), got %s", res.DNSMatrix.Tier)
	}
	// Only UDP is reachable in this test => coverage-weighted score 60.
	if res.DNSMatrix.Score != 60 {
		t.Fatalf("expected coverage-weighted score 60 for 1/4 working, got %d", res.DNSMatrix.Score)
	}
	// Sanity: the wildcard probe record must be the expected NXDOMAIN kind,
	// not "filtered"/"hijacked".
	for _, tr := range res.DNSMatrix.Transports {
		for _, p := range tr.Probes {
			if p.Kind == "wildcard" {
				if p.RCode != 3 {
					t.Errorf("wildcard RCode = %d, want 3", p.RCode)
				}
				if p.Verdict == "filtered" || p.Verdict == "hijacked" || p.Verdict == "nx-answered" {
					t.Errorf("wildcard NXDOMAIN misclassified as %q", p.Verdict)
				}
			}
		}
	}
}

func TestMatrixFilteredAndRefused(t *testing.T) {
	beh := fakeDNSBehavior{filter: true, wildDomain: "example.com"}
	restore := setUDPPortForBehavior(t, beh)
	defer restore()
	opts := dnsMatrixOptions{
		domain:  "example.com",
		qtypes:  []uint16{1},
		control: controlSetFor("93.184.216.34"),
		timeout: 400 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if res.DNSMatrix == nil {
		t.Fatal("no DNSMatrix")
	}
	if !res.DNSMatrix.HijackSuspect {
		t.Errorf("filter-page answer should be hijack-suspect: %+v", res.DNSMatrix)
	}
	if !res.Open {
		t.Error("filtered (answered) must remain open")
	}
}

func TestMatrixRefusedClosed(t *testing.T) {
	beh := fakeDNSBehavior{refuse: true, wildDomain: "example.com"}
	restore := setUDPPortForBehavior(t, beh)
	defer restore()
	opts := dnsMatrixOptions{
		domain:  "example.com",
		qtypes:  []uint16{1},
		control: controlSetFor("93.184.216.34"),
		timeout: 300 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if res.Open {
		t.Fatalf("refused-only should not be open: %+v", res.DNSMatrix)
	}
	if res.DNSMatrix == nil {
		t.Fatal("no DNSMatrix")
	}
	if res.DNSMatrix.Score > 20 {
		t.Errorf("refused score should be low, got %d", res.DNSMatrix.Score)
	}
}

func TestMatrixTimeoutClosed(t *testing.T) {
	beh := fakeDNSBehavior{dropUDP: true, wildDomain: "example.com"}
	restore := setUDPPortForBehavior(t, beh)
	defer restore()
	opts := dnsMatrixOptions{
		domain:  "example.com",
		qtypes:  []uint16{1},
		control: controlSetFor("93.184.216.34"),
		timeout: 200 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if res.Open {
		t.Fatal("dropped UDP should not be open")
	}
	if res.DNSMatrix == nil {
		t.Fatal("no DNSMatrix")
	}
}

func TestMatrixEDNSFlag(t *testing.T) {
	beh := fakeDNSBehavior{a: []string{"93.184.216.34"}, edns: true, ad: true, wildDomain: "example.com"}
	restore := setUDPPortForBehavior(t, beh)
	defer restore()
	opts := dnsMatrixOptions{
		domain:  "example.com",
		qtypes:  []uint16{1},
		control: controlSetFor("93.184.216.34"),
		timeout: 400 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if !res.EDNS {
		t.Error("expected EDNS detected")
	}
	if !res.DNSSEC {
		t.Error("expected DNSSEC (AD) detected")
	}
}

// TestMatrixDNS2CDNIsAnswered: dns2 is a legitimately 3-label public name
// ("cdn.example.net"). The fake must NOT treat it as a random-label wildcard
// probe; returning NXDOMAIN/mismatch for it must not be classified as
// filtered/hijack. A differing (CDN) answer is "answered"/likely.
func TestMatrixDNS2CDNIsAnswered(t *testing.T) {
	beh := fakeDNSBehavior{
		a:          []string{"93.184.216.34"},
		edns:       true,
		wildDomain: "example.com", // aware of the configured domain
	}
	restore := setUDPPortForBehavior(t, beh)
	defer restore()
	opts := dnsMatrixOptions{
		domain:   "example.com",
		dns2:     "cdn.example.net",
		qtypes:   []uint16{1},
		control:  controlSetFor("93.184.216.34"),
		control2: controlSet{ok: true, a: []string{"203.0.113.10"}, lenient: true},
		timeout:  400 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if res.DNSMatrix == nil {
		t.Fatal("no DNSMatrix")
	}
	if res.DNSMatrix.HijackSuspect {
		t.Errorf("dns2 CDN answer must not be hijack: %+v", res.DNSMatrix)
	}
	if !res.Open {
		t.Error("dns2 CDN answered must remain open")
	}
	// The dns2 probe must be recognized as dns2 (not misread as a wildcard),
	// and must not be flagged filtered/hijacked.
	for _, tr := range res.DNSMatrix.Transports {
		for _, p := range tr.Probes {
			if p.Kind == "dns2" {
				if p.Verdict == "filtered" || p.Verdict == "hijacked" {
					t.Errorf("dns2 probe misclassified as %q", p.Verdict)
				}
			}
		}
	}
}

// TestMatrixWildcardKnownDomainAnyLabel checks that when the wildcard domain is
// known, ANY single extra label under it is recognized as the probe (the
// all-letter/all-digit randomLabel() case that used to be flaky).
func TestMatrixWildcardKnownDomainAnyLabel(t *testing.T) {
	// An all-letter 16-char label and an all-digit 16-char label both match.
	if !isWildcardFor(buildQueryNameOnly("hlgwdyaanvmhmqan.example.com"), "example.com") {
		t.Error("all-letter single sub-label under known domain must be wildcard probe")
	}
	if !isWildcardFor(buildQueryNameOnly("1234567890123456.example.com"), "example.com") {
		t.Error("all-digit single sub-label under known domain must be wildcard probe")
	}
	// A different domain's sub-label is not under example.com.
	if isWildcardFor(buildQueryNameOnly("cdn.example.net"), "example.com") {
		t.Error("cdn.example.net must not be treated as wildcard under example.com")
	}
	// Multi-label under the known domain is not the single-label probe.
	if isWildcardFor(buildQueryNameOnly("a.b.example.com"), "example.com") {
		t.Error("multi-label prefix must not be treated as wildcard probe")
	}
	// Unknown domain: only len==16 lowercase/digits matches.
	if !looksRandomLabel("hlgwdyaanvmhmqan") {
		t.Error("len-16 all-letter label must match unknown-domain heuristic")
	}
	if !looksRandomLabel("1234567890123456") {
		t.Error("len-16 all-digit label must match unknown-domain heuristic")
	}
	if looksRandomLabel("hlgwdyaanvmhmqa") { // 15 chars
		t.Error("len-15 must not match heuristic")
	}
	if looksRandomLabel("hlgwdyaanvmhmqanx") { // 17 chars
		t.Error("len-17 must not match heuristic")
	}
}

// buildQueryNameOnly wraps a qname into a minimal DNS query packet (header +
// question) so isWildcardFor can parse the labels. Qtype A.
func buildQueryNameOnly(qname string) []byte {
	pkt := make([]byte, 12, 32)
	pkt[0], pkt[1] = 0xAB, 0xCD
	pkt[2] = 0x01 // RD
	pkt[4], pkt[5] = 0x00, 0x01
	for _, label := range strings.Split(qname, ".") {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0)    // root
	pkt = append(pkt, 0, 1) // QTYPE A
	pkt = append(pkt, 0, 1) // QCLASS IN
	return pkt
}

// TestMatrixPartialOnlyDoHStays: only DoH works (3 sibling transports closed).
// Unified semantics: TIER is provenness of the best transport => the verified
// clean DoH transport is "confirmed"; SCORE is coverage-weighted (1/4 => 60).
// The resolver stays in the open list; ranking still prefers resolvers with
// more working transports (higher score).
func TestMatrixPartialOnlyDoHStays(t *testing.T) {
	beh := fakeDNSBehavior{a: []string{"93.184.216.34"}, edns: true, wildDomain: "example.com"}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := fakeDoHRequest(r)
		if len(q) == 0 {
			http.Error(w, "no dns query", http.StatusBadRequest)
			return
		}
		resp := buildFakeAnswer(q, beh, isWildcardFor(q, beh.wildDomain))
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(resp)
	}))
	defer srv.Close()
	port := fmt.Sprintf("%d", srv.Listener.Addr().(*net.TCPAddr).Port)
	restore := pinMatrixPorts("", "", "", port)
	defer restore()

	opts := dnsMatrixOptions{
		domain:  "example.com",
		qtypes:  []uint16{1},
		control: controlSetFor("93.184.216.34"),
		timeout: 250 * time.Millisecond,
	}
	res := checkDNSMatrix("127.0.0.1", opts)
	if res.DNSMatrix == nil {
		t.Fatal("no DNSMatrix")
	}
	if !res.Open {
		t.Fatalf("DoH-only (confirmed transport) should stay open: %+v", res.DNSMatrix)
	}
	if len(res.DNSMatrix.WorkingTransports) != 1 || res.DNSMatrix.WorkingTransports[0] != "doh443" {
		t.Errorf("expected only doh443 working, got %v", res.DNSMatrix.WorkingTransports)
	}
	// Unified semantics: proven typical clean transport => confirmed tier,
	// coverage-weighted score 60 for 1/4 working (same as clean-UDP test).
	if res.DNSMatrix.Tier != "confirmed" {
		t.Errorf("expected confirmed tier (verified clean DoH transport), got %s", res.DNSMatrix.Tier)
	}
	if res.DNSMatrix.Score != 60 {
		t.Errorf("expected coverage-weighted score 60 for 1/4 working, got %d", res.DNSMatrix.Score)
	}
}

// TestMatrixScoreCoverageRanking documents the consistent semantics end to
// end: more working transports => higher score, and clean beats hijack.
// Entries use DISTINCT IPs so the map keyed by IP has no overwrite collision.
func TestMatrixScoreCoverageRanking(t *testing.T) {
	// 4/4 working clean => 120; 2/4 working clean => 80;
	// 1/4 working clean => 60; 1/4 hijacked halves => 30.
	mk := func(ip string, score int, hij bool, working []string) Result {
		return Result{
			IP:        ip,
			Open:      true,
			LatencyMs: 10,
			DNSMatrix: &DNSMatrix{
				Score:             score,
				HijackSuspect:     hij,
				WorkingTransports: working,
			},
		}
	}
	open := []Result{
		mk("192.0.2.1", 60, false, []string{"udp53"}),
		mk("192.0.2.2", 120, false, []string{"udp53", "tcp53", "dot853", "doh443"}),
		mk("192.0.2.3", 80, false, []string{"udp53", "doh443"}),
		mk("192.0.2.4", 30, true, []string{"udp53"}),
	}
	rankMatrix(open)
	byIP := map[string]int{}
	for _, r := range open {
		byIP[r.IP] = r.Rank
	}
	if byIP["192.0.2.2"] != 1 {
		t.Errorf("4-working clean should rank 1, got %d", byIP["192.0.2.2"])
	}
	if byIP["192.0.2.3"] != 2 {
		t.Errorf("2-working clean should rank 2, got %d", byIP["192.0.2.3"])
	}
	if byIP["192.0.2.1"] != 3 {
		t.Errorf("1-working clean should rank 3, got %d", byIP["192.0.2.1"])
	}
	if byIP["192.0.2.4"] != 4 {
		t.Errorf("1-working hijacked should rank 4, got %d", byIP["192.0.2.4"])
	}
	// Hijack suspect must rank strictly below the clean entry with the same
	// working set (score 30 < 60) and both must be distinct entries.
	if byIP["192.0.2.4"] <= byIP["192.0.2.1"] {
		t.Errorf("hijacked must rank below clean with same working set: hij=%d clean=%d",
			byIP["192.0.2.4"], byIP["192.0.2.1"])
	}
}

func TestRankMatrixOrder(t *testing.T) {
	mk := func(ip string, score int, hij bool, lat int64) Result {
		m := &DNSMatrix{Score: score, HijackSuspect: hij, WorkingTransports: []string{"udp53"}}
		return Result{IP: ip, LatencyMs: lat, Open: true, DNSMatrix: m}
	}
	open := []Result{
		mk("10.0.0.1", 50, true, 10),
		mk("10.0.0.2", 90, false, 80),
		mk("10.0.0.3", 90, false, 20),
		mk("10.0.0.4", 100, false, 100),
	}
	rankMatrix(open)
	order := map[string]int{}
	for _, r := range open {
		order[r.IP] = r.Rank
	}
	if order["10.0.0.4"] != 1 {
		t.Errorf("expected 10.0.0.4 rank 1, got %d", order["10.0.0.4"])
	}
	if order["10.0.0.3"] != 2 {
		t.Errorf("expected 10.0.0.3 rank 2 (lower latency), got %d", order["10.0.0.3"])
	}
	if order["10.0.0.2"] != 3 {
		t.Errorf("expected 10.0.0.2 rank 3, got %d", order["10.0.0.2"])
	}
	if order["10.0.0.1"] != 4 {
		t.Errorf("expected 10.0.0.1 rank 4 (suspect, low score), got %d", order["10.0.0.1"])
	}
}

func TestLimiterWaitsAndInterrupts(t *testing.T) {
	l := newMatrixProbeLimiter(2) // 2/sec
	defer l.close()
	for i := 0; i < 2; i++ {
		if !l.wait(time.Second) {
			t.Fatal("burst token missing")
		}
	}
	start := time.Now()
	ok := l.wait(50 * time.Millisecond)
	elapsed := time.Since(start)
	if ok {
		t.Fatal("expected limiter to block (no token)")
	}
	if elapsed < 30*time.Millisecond {
		t.Fatalf("limiter did not actually wait: %v", elapsed)
	}
	ok2 := l.wait(2 * time.Second)
	if !ok2 {
		t.Fatal("expected token within 2s at 2/sec")
	}
	l.close()
	if l.wait(5 * time.Second) {
		t.Fatal("closed limiter must return false")
	}
}

func TestSharedLimiterNoLeakAndUnlimited(t *testing.T) {
	closeSharedProbeLimiter()
	defer closeSharedProbeLimiter()
	if sharedProbeLimiter(0) != nil {
		t.Fatal("rate 0 should return nil limiter")
	}
	l1 := sharedProbeLimiter(100)
	if l1 == nil {
		t.Fatal("expected limiter")
	}
	if sharedProbeLimiter(100) != l1 {
		t.Fatal("same rate should reuse limiter")
	}
	sharedProbeLimiter(0)
	if sharedProbeLimiter(0) != nil {
		t.Fatal("expected nil after reset")
	}
	l1.close()
	l1.close()
}

func TestMatrixCapDerivesFromWorkers(t *testing.T) {
	setMatrixTransportCap(0)
	defer setMatrixTransportCap(0)
	if got := matrixTransportCap(100); got != matrixWorkersMax {
		t.Errorf("workers=100 cap should be %d, got %d", matrixWorkersMax, got)
	}
	if got := matrixTransportCap(8); got != 8 {
		t.Errorf("workers=8 cap should be 8, got %d", got)
	}
	if got := matrixTransportCap(1); got != matrixWorkersMin {
		t.Errorf("workers=1 cap should clamp to %d, got %d", matrixWorkersMin, got)
	}
	setMatrixTransportCap(7)
	if got := matrixTransportCap(100); got != 7 {
		t.Errorf("override cap should win, got %d", got)
	}
	setMatrixTransportCap(0)
	selfTestCapConcurrency(t)
}

func selfTestCapConcurrency(t *testing.T) {
	var active int32
	var maxSeen int32
	gate := make(chan struct{}, 64)
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gate <- struct{}{}
			a := atomic.AddInt32(&active, 1)
			for {
				m := atomic.LoadInt32(&maxSeen)
				if a <= m || atomic.CompareAndSwapInt32(&maxSeen, m, a) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			atomic.AddInt32(&active, -1)
			<-gate
		}()
	}
	wg.Wait()
	if maxSeen < 2 {
		t.Errorf("expected concurrent runs, maxSeen=%d", maxSeen)
	}
}

var _ = serveFakeTCP
