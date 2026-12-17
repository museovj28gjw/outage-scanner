package main

// Tests for the staged SNI check (snistage.go). All servers are local
// (127.0.0.1 loopback — TCP loopback works in the sandbox, UDP does
// not, so no UDP is used anywhere here). sniPort is overridden per
// test to point at the local listener, like the dohPort pattern.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testTLSCert builds a self-signed ECDSA cert for example.com /
// allowed.example.com / www.google.com + 127.0.0.1.
func testTLSCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"example.com", "allowed.example.com", "www.google.com"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// setSNIPort points the staged check at a local listener's port and
// restores sniPort when the test ends.
func setSNIPort(t *testing.T, ln net.Listener) {
	t.Helper()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	old := sniPort
	sniPort = port
	t.Cleanup(func() { sniPort = old })
}

// serveTLS starts a TLS listener with cfg and serves HTTP on it.
func serveTLS(t *testing.T, cfg *tls.Config, h http.Handler) net.Listener {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go http.Serve(ln, h) //nolint:errcheck // listener closes at cleanup
	return ln
}

// rejectingServerConfig returns a TLS config that serves cert for
// allowed.example.com and returns an error (=> server sends a TLS
// alert) for every other SNI, including no SNI.
func rejectingServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hi.ServerName == "allowed.example.com" {
				return &cert, nil
			}
			return nil, fmt.Errorf("SNI %q not served here", hi.ServerName)
		},
	}
}

func okHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "test-front/1.0")
	fmt.Fprint(w, "hello")
}

// TestSNIStagedAccept: a server that accepts any SNI => tls-ok.
func TestSNIStagedAccept(t *testing.T) {
	cert := testTLSCert(t)
	ln := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}}, http.HandlerFunc(okHandler))
	setSNIPort(t, ln)
	res := checkSNIStaged("127.0.0.1", "example.com", 5*time.Second, "", "")
	if !res.Open {
		t.Fatalf("open=false, want true: %+v", res)
	}
	if res.Verdict != "tls-ok/sni-match" {
		t.Fatalf("verdict=%q, want tls-ok/sni-match: detail=%q", res.Verdict, res.Detail)
	}
	if !strings.Contains(res.Detail, "sans=") {
		t.Fatalf("detail %q does not list SANs", res.Detail)
	}
	if !strings.Contains(res.Detail, "control=both-open") {
		t.Fatalf("detail %q does not record the both-open control", res.Detail)
	}
}

// TestSNIStagedAlert: GetCertificate rejects the SNI with an error, so
// the server sends a TLS alert. The path is OPEN (the server answered)
// and the verdict must be tls-alert — never "closed".
func TestSNIStagedAlert(t *testing.T) {
	cert := testTLSCert(t)
	ln := serveTLS(t, rejectingServerConfig(cert), http.HandlerFunc(okHandler))
	setSNIPort(t, ln)
	// Baseline is another rejected SNI (not ""): Go's server serves its
	// default cert for an empty-SNI ClientHello without calling
	// GetCertificate, so "" would succeed here and the control would
	// (correctly) rewrite the verdict to sni-blocked — see
	// TestBaselineSNIBlocked. Two rejected SNIs => both-open => the
	// raw tls-alert verdict survives.
	// host is set on purpose: the front-check must NOT run when the
	// handshake failed, so Detail must have no front-* at all.
	res := checkSNIStaged("127.0.0.1", "blocked.example.com", 5*time.Second, "other-blocked.example.com", "example.com")
	if !res.Open {
		t.Fatalf("open=false, want true (an alert means the path is open): %+v", res)
	}
	if res.Verdict != "tls-alert" {
		t.Fatalf("verdict=%q, want tls-alert: detail=%q", res.Verdict, res.Detail)
	}
	if !strings.Contains(res.Detail, "alert:") {
		t.Fatalf("detail %q does not save the alert text", res.Detail)
	}
	if strings.Contains(res.Detail, "front-") {
		t.Fatalf("detail %q ran a front-check after a failed handshake", res.Detail)
	}
}

// TestSNIStagedReset: a server that accepts TCP then immediately
// closes => tls-reset (or tls-timeout), Open=false.
func TestSNIStagedReset(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	setSNIPort(t, ln)
	res := checkSNIStaged("127.0.0.1", "example.com", 5*time.Second, "", "")
	if res.Open {
		t.Fatalf("open=true, want false: %+v", res)
	}
	if !strings.Contains(res.Detail, "staged=tls-reset") && !strings.Contains(res.Detail, "staged=tls-timeout") {
		t.Fatalf("detail %q has no staged=tls-reset/tls-timeout", res.Detail)
	}
	// Baseline resets too, so the control verdict is ip-blocked.
	if res.Verdict != "ip-blocked" {
		t.Fatalf("verdict=%q, want ip-blocked: detail=%q", res.Verdict, res.Detail)
	}
}

// TestSNIStagedTCPRefused: nothing listening on the port => tcp-refused
// at the TCP stage, and ip-blocked from the control (baseline refused too).
func TestSNIStagedTCPRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close() // free the port: nothing listens there now
	setSNIPort(t, ln)
	res := checkSNIStaged("127.0.0.1", "example.com", 5*time.Second, "", "")
	if res.Open {
		t.Fatalf("open=true, want false: %+v", res)
	}
	if !strings.Contains(res.Detail, "staged=tcp-refused") {
		t.Fatalf("detail %q has no staged=tcp-refused", res.Detail)
	}
	if res.Verdict != "ip-blocked" {
		t.Fatalf("verdict=%q, want ip-blocked: detail=%q", res.Verdict, res.Detail)
	}
}

// TestSNIControlTable: the pure control-verdict table.
func TestSNIControlTable(t *testing.T) {
	cases := []struct{ target, baseline, want string }{
		{"tls-timeout", "tls-ok", "sni-blocked"},
		{"tls-reset", "tls-alert", "sni-blocked"},
		{"tcp-refused", "tls-ok", "sni-blocked"},
		{"tls-timeout", "tls-timeout", "ip-blocked"},
		{"tls-reset", "tcp-refused", "ip-blocked"},
		{"tls-ok/sni-match", "tls-timeout", "sni-allowed"},
		{"tls-alert", "tls-reset", "sni-allowed"},
		{"tls-alert", "tls-ok", "sni-blocked"},
		{"tls-ok/sni-match", "tls-ok", ""},
		{"tls-ok/sni-match", "tls-alert", ""},
		{"tls-alert", "tls-alert", ""},
	}
	for _, c := range cases {
		got, label := sniControlVerdict(c.target, c.baseline)
		if got != c.want {
			t.Errorf("sniControlVerdict(%q, %q) = %q, want %q", c.target, c.baseline, got, c.want)
		}
		if c.want != "" && label != c.want {
			t.Errorf("sniControlVerdict(%q, %q) label = %q, want %q", c.target, c.baseline, label, c.want)
		}
		if c.want == "" && label != "both-open" {
			t.Errorf("sniControlVerdict(%q, %q) label = %q, want both-open", c.target, c.baseline, label)
		}
	}
}

// TestBaselineSNIBlocked: target SNI rejected with an alert while the
// baseline SNI succeeds => sni-blocked, and Open stays true because the
// server answered (the path is open; this SNI is refused).
func TestBaselineSNIBlocked(t *testing.T) {
	cert := testTLSCert(t)
	ln := serveTLS(t, rejectingServerConfig(cert), http.HandlerFunc(okHandler))
	setSNIPort(t, ln)
	res := checkSNIStaged("127.0.0.1", "blocked.example.com", 5*time.Second, "allowed.example.com", "")
	if res.Verdict != "sni-blocked" {
		t.Fatalf("verdict=%q, want sni-blocked: detail=%q", res.Verdict, res.Detail)
	}
	if !res.Open {
		t.Fatalf("open=false, want true (alert = path open): %+v", res)
	}
	if !strings.Contains(res.Detail, "control=sni-blocked") || !strings.Contains(res.Detail, "alert:") {
		t.Fatalf("detail %q does not record control=sni-blocked + the alert", res.Detail)
	}
}

// TestBaselineIPBlocked: both target and baseline handshakes fail
// (reset server) => ip-blocked.
func TestBaselineIPBlocked(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	setSNIPort(t, ln)
	res := checkSNIStaged("127.0.0.1", "example.com", 5*time.Second, "allowed.example.com", "")
	if res.Verdict != "ip-blocked" {
		t.Fatalf("verdict=%q, want ip-blocked: detail=%q", res.Verdict, res.Detail)
	}
	if res.Open {
		t.Fatalf("open=true, want false: %+v", res)
	}
}

// --- SNI-selective server for the sni-allowed case --------------------
// It reads the ClientHello, closes the connection when its SNI equals
// blockSNI (client sees reset/EOF), and otherwise completes a TLS
// handshake with cert. GetCertificate cannot produce a reset, so the
// SNI has to be sniffed from the ClientHello bytes.

// replayConn replays buffered bytes first, then reads from the live conn.
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// readClientHello reads one TLS ClientHello record and returns the raw
// record bytes plus the SNI inside it ("" if none / unparsable).
func readClientHello(c net.Conn) ([]byte, string, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, "", err
	}
	if hdr[0] != 0x16 {
		return nil, "", fmt.Errorf("not a TLS handshake record")
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if n <= 0 || n > 16384 {
		return nil, "", fmt.Errorf("bad ClientHello length %d", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, "", err
	}
	return append(hdr, body...), parseClientHelloSNI(body), nil
}

// parseClientHelloSNI extracts the server_name from a ClientHello body.
// Bounds-checked throughout; "" on any parse failure.
func parseClientHelloSNI(b []byte) string {
	if len(b) < 4 || b[0] != 0x01 {
		return ""
	}
	p := b[4:]
	if len(p) < 2+32+1 {
		return ""
	}
	p = p[2+32:]
	n := int(p[0])
	p = p[1:]
	if len(p) < n+2 {
		return ""
	}
	p = p[n:]
	n = int(p[0])<<8 | int(p[1])
	p = p[2:]
	if len(p) < n+1 {
		return ""
	}
	p = p[n:]
	n = int(p[0])
	p = p[1:]
	if len(p) < n+2 {
		return ""
	}
	p = p[n:]
	extLen := int(p[0])<<8 | int(p[1])
	p = p[2:]
	if len(p) < extLen {
		return ""
	}
	p = p[:extLen]
	for len(p) >= 4 {
		typ := int(p[0])<<8 | int(p[1])
		l := int(p[2])<<8 | int(p[3])
		p = p[4:]
		if len(p) < l {
			return ""
		}
		data := p[:l]
		p = p[l:]
		if typ != 0 {
			continue
		}
		if len(data) < 2 {
			return ""
		}
		d := data[2:]
		for len(d) >= 3 {
			nameLen := int(d[1])<<8 | int(d[2])
			if len(d) < 3+nameLen {
				return ""
			}
			return string(d[3 : 3+nameLen])
		}
		return ""
	}
	return ""
}

// serveSNISelective starts a listener that kills handshakes whose SNI
// equals blockSNI and completes the TLS handshake for any other SNI.
func serveSNISelective(t *testing.T, blockSNI string, cert tls.Certificate) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetReadDeadline(time.Now().Add(5 * time.Second))
				hello, sni, err := readClientHello(c)
				if err != nil || sni == blockSNI {
					return // close: client sees reset/EOF mid-handshake
				}
				rc := &replayConn{Conn: c, r: io.MultiReader(bytes.NewReader(hello), c)}
				tc := tls.Server(rc, &tls.Config{Certificates: []tls.Certificate{cert}})
				if err := tc.Handshake(); err != nil {
					return
				}
				// Hold briefly so the client finishes, then close.
				time.Sleep(200 * time.Millisecond)
			}(c)
		}
	}()
	return ln
}

// TestBaselineSNIAllowed: target SNI handshakes fine while the baseline
// SNI is killed mid-handshake => sni-allowed.
func TestBaselineSNIAllowed(t *testing.T) {
	cert := testTLSCert(t)
	ln := serveSNISelective(t, "example.com", cert)
	setSNIPort(t, ln)
	res := checkSNIStaged("127.0.0.1", "allowed.example.com", 5*time.Second, "example.com", "")
	if res.Verdict != "sni-allowed" {
		t.Fatalf("verdict=%q, want sni-allowed: detail=%q", res.Verdict, res.Detail)
	}
	if !res.Open {
		t.Fatalf("open=false, want true: %+v", res)
	}
	if !strings.Contains(res.Detail, "control=sni-allowed") || !strings.Contains(res.Detail, "baseline=tls-reset") {
		t.Fatalf("detail %q does not record control=sni-allowed + baseline reset", res.Detail)
	}
}

// TestFrontCheckOK: after a successful handshake, one HTTP GET with the
// given Host header returns 200 and the Server header is recorded.
func TestFrontCheckOK(t *testing.T) {
	cert := testTLSCert(t)
	ln := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" {
			http.Error(w, "wrong host", http.StatusBadRequest)
			return
		}
		okHandler(w, r)
	}))
	setSNIPort(t, ln)
	res := checkSNIStaged("127.0.0.1", "example.com", 5*time.Second, "", "example.com")
	if !res.Open || !strings.HasPrefix(res.Verdict, "tls-ok") {
		t.Fatalf("open=%v verdict=%q, want open tls-ok: detail=%q", res.Open, res.Verdict, res.Detail)
	}
	if !strings.Contains(res.Detail, "front-ok status=200") {
		t.Fatalf("detail %q has no front-ok status=200", res.Detail)
	}
	if !strings.Contains(res.Detail, "server=test-front/1.0") {
		t.Fatalf("detail %q has no server=test-front/1.0", res.Detail)
	}
}

// TestFrontCheckSkippedWithoutHost: host == "" means no front-check.
func TestFrontCheckSkippedWithoutHost(t *testing.T) {
	cert := testTLSCert(t)
	ln := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}}, http.HandlerFunc(okHandler))
	setSNIPort(t, ln)
	res := checkSNIStaged("127.0.0.1", "example.com", 5*time.Second, "", "")
	if strings.Contains(res.Detail, "front-") {
		t.Fatalf("detail %q ran a front-check with no host", res.Detail)
	}
}

// TestCDNLoadRanges: the real data/cdn-ranges.txt parses to valid CIDRs.
func TestCDNLoadRanges(t *testing.T) {
	cidrs, err := loadCDNRanges("data")
	if err != nil {
		t.Fatalf("loadCDNRanges(data): %v", err)
	}
	if len(cidrs) < 100 {
		t.Fatalf("got %d CIDRs, want >= 100", len(cidrs))
	}
	for _, c := range cidrs {
		if _, _, err := net.ParseCIDR(c); err != nil {
			t.Fatalf("bad CIDR %q: %v", c, err)
		}
	}
	if cidrs[0] != "104.154.0.0/15" {
		t.Fatalf("first CIDR = %q, want 104.154.0.0/15", cidrs[0])
	}
}

// TestCDNLoadRangesBad: bad CIDR, missing file, and empty file all error.
func TestCDNLoadRangesBad(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cdn-ranges.txt"), []byte("# comment\n10.0.0.0/8\nnot-a-cidr\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCDNRanges(dir); err == nil {
		t.Fatal("want error for bad CIDR, got nil")
	}
	if _, err := loadCDNRanges(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("want error for missing data dir, got nil")
	}
	empty := t.TempDir()
	if err := os.WriteFile(filepath.Join(empty, "cdn-ranges.txt"), []byte("# only comments\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCDNRanges(empty); err == nil {
		t.Fatal("want error for a file with no CIDRs, got nil")
	}
}

// ---- v7.1: fresh, parallel baseline (no cache) ----

// countingServer serves cert for any SNI, counts handshakes whose SNI is
// `watch`, and sleeps `delay` in every handshake.
func countingServer(t *testing.T, watch string, delay time.Duration, counter *atomic.Int64) net.Listener {
	cert := testTLSCert(t)
	return serveTLS(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hi.ServerName == watch {
				counter.Add(1)
			}
			time.Sleep(delay)
			return &cert, nil
		},
	}, http.HandlerFunc(okHandler))
}

// Every SNI gets its OWN baseline handshake (the old cache made 1 for all).
func TestBaselineIsFreshPerSNI(t *testing.T) {
	var n atomic.Int64
	ln := countingServer(t, "base.example.com", 0, &n)
	setSNIPort(t, ln)
	chk := sniStagedChecker(5*time.Second, "base.example.com", "")
	for _, sni := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		chk(job{ip: "127.0.0.1", port: 443, sni: sni})
	}
	if got := n.Load(); got != 3 {
		t.Fatalf("baseline handshakes = %d, want 3 (one per SNI)", got)
	}
}

// The baseline runs IN PARALLEL: with a 300ms server delay per handshake,
// one check takes ~300ms, not ~600ms.
func TestBaselineRunsInParallel(t *testing.T) {
	var n atomic.Int64
	ln := countingServer(t, "base.example.com", 300*time.Millisecond, &n)
	setSNIPort(t, ln)
	start := time.Now()
	res := checkSNIStaged("127.0.0.1", "a.example.com", 5*time.Second, "base.example.com", "")
	el := time.Since(start)
	if !res.Open || n.Load() != 1 {
		t.Fatalf("res=%+v baseline=%d", res, n.Load())
	}
	if el > 520*time.Millisecond {
		t.Fatalf("check took %v: baseline ran after the main handshake, not in parallel", el)
	}
}

// A wrong baseline for one SNI must not decide the verdict of the next.
func TestWrongBaselineDoesNotPoisonOthers(t *testing.T) {
	var n atomic.Int64
	ln := countingServer(t, "none", 0, &n)
	setSNIPort(t, ln)
	old := baselineFn
	defer func() { baselineFn = old }()
	var calls atomic.Int64
	baselineFn = func(ip string, port int, b string, to time.Duration) string {
		if calls.Add(1) == 1 {
			return "tls-timeout" // a one-off wrong baseline
		}
		return "tls-ok"
	}
	chk := sniStagedChecker(5*time.Second, "base.example.com", "")
	r1 := chk(job{ip: "127.0.0.1", port: 443, sni: "a.example.com"})
	r2 := chk(job{ip: "127.0.0.1", port: 443, sni: "b.example.com"})
	if r1.Verdict != "sni-allowed" {
		t.Fatalf("r1=%q", r1.Verdict)
	}
	if !strings.HasPrefix(r2.Verdict, "tls-ok") || !strings.Contains(r2.Detail, "control=both-open") {
		t.Fatalf("r2 was poisoned by r1's baseline: %q %q", r2.Verdict, r2.Detail)
	}
}

// local-error in the baseline never erases a successful target handshake.
func TestBaselineLocalErrorKeepsSuccess(t *testing.T) {
	var n atomic.Int64
	ln := countingServer(t, "none", 0, &n)
	setSNIPort(t, ln)
	old := baselineFn
	defer func() { baselineFn = old }()
	baselineFn = func(ip string, port int, b string, to time.Duration) string { return "tcp-local-error" }
	res := checkSNIStaged("127.0.0.1", "a.example.com", 5*time.Second, "base.example.com", "")
	if !res.Open || !strings.HasPrefix(res.Verdict, "tls-ok") {
		t.Fatalf("successful handshake was overwritten: %+v", res)
	}
	if !strings.Contains(res.Detail, "control=local-error") {
		t.Fatalf("detail %q lacks control=local-error", res.Detail)
	}
}
