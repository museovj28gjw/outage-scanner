package main

// P0-B: staged SNI check for SNI-spoofing.
//
// The old checkSNI did one tls.DialWithDialer and lumped every
// non-timeout error into "closed" via dialVerdict. That hid the most
// informative case: a TLS alert from the server means the path is OPEN
// (the server itself rejected the SNI) — indistinguishable from a RST
// that means the path is blocked. This file splits the check into
// stages so each failure is named:
//
//	TCP dial:   tcp-timeout / tcp-refused / tcp-unreachable / tcp-error
//	TLS shake:  tls-timeout / tls-reset / tls-alert / tls-ok / tls-error
//
// Open=true for tls-alert and tls-ok (the server answered); false for
// every blocked stage. A baseline/control handshake with a neutral SNI
// (or no SNI when baseline is "") on the same IP then turns the staged
// verdict into the SNI-spoofing verdict: sni-blocked / ip-blocked /
// sni-allowed (see sniControlVerdict).
//
// Stdlib only, same package as main.go (reuses sanMatch, dataPath,
// dedupStrings, Result, job, checker).

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// sniPort is the TCP port staged SNI checks dial (443 in production).
// Tests override it to point at a local TLS server, like dohPort.
var sniPort = "443"

// stagedOutcome is the result of one TCP+TLS handshake stage.
type stagedOutcome struct {
	// verdict is one of: tcp-timeout, tcp-refused, tcp-unreachable,
	// tcp-error, tls-timeout, tls-reset, tls-alert, tls-ok, tls-error.
	verdict string
	conn    *tls.Conn // non-nil only for tls-ok; the caller owns it
	alert   string    // alert text for tls-alert, e.g. "handshake failure"
	cn      string    // leaf cert CommonName (tls-ok only)
	sans    []string  // leaf cert DNS SANs (tls-ok only)
	hasCert bool      // a peer certificate was presented (tls-ok only)
	err     error     // underlying error, for Detail
}

// stagedOpen reports whether a staged verdict means the path answered:
// the server completed the handshake (tls-ok) or rejected it with a
// TLS alert (tls-alert). A reset/timeout/refused never opens the path.
func stagedOpen(v string) bool {
	return v == "tls-alert" || strings.HasPrefix(v, "tls-ok")
}

// stagedLocal: the verdict came from OUR side (socket limits), not the network.
func stagedLocal(v string) bool { return strings.HasSuffix(v, "local-error") }

// tcpDialVerdict names a TCP dial failure. A timeout stays a timeout;
// refused/unreachable are instant failures, not timeouts.
func tcpDialVerdict(err error) string {
	if isLocalErr(err) {
		return "tcp-local-error" // OUR socket limit, says nothing about the target
	}
	if isTimeoutErr(err) {
		return "tcp-timeout"
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "tcp-refused"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "tcp-unreachable"
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "tcp-timeout"
	}
	// Last resort for wrapped errors that lost their type.
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection refused"):
		return "tcp-refused"
	case strings.Contains(msg, "unreachable"), strings.Contains(msg, "no route"):
		return "tcp-unreachable"
	case strings.Contains(msg, "timed out"), strings.Contains(msg, "i/o timeout"):
		return "tcp-timeout"
	}
	return "tcp-error"
}

// tlsHandshakeVerdict names a TLS handshake failure. The important
// split is alert (server answered: path open) vs reset/EOF (something
// killed the handshake: path blocked). A received alert arrives as
// *net.OpError{Op: "remote error"} wrapping the unexported alert value
// (crypto/tls/conn.go) — NOT as the exported tls.AlertError, which is
// only the QUIC path — so the OpError is what errors.As must look for.
func tlsHandshakeVerdict(err error) (verdict, alert string) {
	if isTimeoutErr(err) {
		return "tls-timeout", ""
	}
	var ae tls.AlertError
	if errors.As(err, &ae) {
		return "tls-alert", strings.TrimPrefix(ae.Error(), "tls: ")
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "remote error" && opErr.Err != nil {
		return "tls-alert", strings.TrimPrefix(opErr.Err.Error(), "tls: ")
	}
	// v7: no more guessing from the words "alert"/"eof" inside an error
	// text (a certificate error mentioning "alert" used to look like an
	// open path). Only typed errors count.
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return "tls-reset", ""
	}
	if isLocalErr(err) {
		return "tls-local-error", ""
	}
	return "tls-error", ""
}

// stagedHandshake dials TCP to ip:sniPort and then does a TLS handshake
// with ServerName=sni ("" sends no SNI). The two stages have separate
// deadlines: the dial has its own timeout, the handshake gets a fresh
// one, so a slow handshake is not blamed on the dial. On tls-ok the
// returned conn is open (deadline cleared); the caller must close it.
func stagedHandshake(ip, sni string, timeout time.Duration) stagedOutcome {
	port, _ := strconv.Atoi(sniPort)
	return stagedHandshakePort(ip, port, sni, timeout)
}

// stagedHandshakePort is stagedHandshake on an explicit port (v7: SNI
// checks and the path probe are no longer stuck on 443).
func stagedHandshakePort(ip string, port int, sni string, timeout time.Duration) stagedOutcome {
	var raw net.Conn
	err := retryLocal(func() error {
		var derr error
		raw, derr = (&net.Dialer{Timeout: timeout}).Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		return derr
	})
	if err != nil {
		return stagedOutcome{verdict: tcpDialVerdict(err), err: err}
	}
	cfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // we only test the handshake, not the cert
	}
	tc := tls.Client(raw, cfg)
	tc.SetDeadline(time.Now().Add(timeout)) // separate handshake deadline
	if err := tc.Handshake(); err != nil {
		tc.Close() // also closes the raw conn
		v, alert := tlsHandshakeVerdict(err)
		return stagedOutcome{verdict: v, alert: alert, err: err}
	}
	tc.SetDeadline(time.Time{}) // clear: the front-check sets its own
	out := stagedOutcome{verdict: "tls-ok", conn: tc}
	if certs := tc.ConnectionState().PeerCertificates; len(certs) > 0 {
		out.hasCert = true
		out.cn = certs[0].Subject.CommonName
		out.sans = certs[0].DNSNames
	}
	return out
}

// sniControlVerdict compares the target staged verdict with the baseline
// staged verdict (same IP, neutral SNI or no SNI) and returns the
// SNI-spoofing verdict. The second return is the control label, always
// set, and is recorded in Detail even when no override applies.
//
//	target blocked, baseline open  -> sni-blocked (only this SNI is killed)
//	both blocked                    -> ip-blocked (the IP/port is dead)
//	target open, baseline blocked   -> sni-allowed (only this SNI gets through)
//	target alert, baseline ok       -> sni-blocked (server serves the
//	                                   neutral SNI but refuses this one;
//	                                   path is still open: Open stays true)
//	both open                       -> "" (keep the target verdict)
func sniControlVerdict(target, baseline string) (verdict, label string) {
	// A local error (our own socket limit) must never become "blocked".
	if stagedLocal(target) || stagedLocal(baseline) {
		return "", "local-error"
	}
	tOpen := stagedOpen(target)
	bOpen := stagedOpen(baseline)
	switch {
	case !tOpen && bOpen:
		return "sni-blocked", "sni-blocked"
	case !tOpen && !bOpen:
		return "ip-blocked", "ip-blocked"
	case tOpen && !bOpen:
		return "sni-allowed", "sni-allowed"
	case target == "tls-alert" && baseline == "tls-ok":
		return "sni-blocked", "sni-blocked"
	default:
		return "", "both-open"
	}
}

// frontCheck sends one HTTP/1.1 GET over an established TLS connection
// and returns the status code and Server header. It runs only after a
// successful handshake (never on a failed one). readHTTPBody cannot be
// reused here: it discards the headers, and the Server header is what
// this check is for — so this is a small bufio reader with the same
// body rules (Content-Length, chunked, read-to-EOF on Connection:
// close). A body read problem does not fail the check: the status line
// and Server header are the evidence, and the connection is closed by
// the caller right after.
func frontCheck(conn *tls.Conn, host string, timeout time.Duration) (status int, server string, err error) {
	conn.SetDeadline(time.Now().Add(timeout))
	req := "GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return 0, "", err
	}
	br := bufio.NewReader(io.LimitReader(conn, maxHTTPBody+64*1024))
	line, err := br.ReadString('\n')
	if err != nil {
		return 0, "", err
	}
	if fields := strings.Fields(line); len(fields) >= 2 {
		status, _ = strconv.Atoi(fields[1])
	}
	length := -1
	chunked := false
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			return status, server, err
		}
		h = strings.TrimSpace(h)
		if h == "" {
			break
		}
		lower := strings.ToLower(h)
		if strings.HasPrefix(lower, "server:") {
			server = strings.TrimSpace(h[len("server:"):])
		}
		if strings.HasPrefix(lower, "content-length:") {
			if n, ok := parseContentLength(h); ok {
				length = n
			}
		}
		if strings.HasPrefix(lower, "transfer-encoding:") && strings.Contains(lower, "chunked") {
			chunked = true
		}
	}
	// Drain the body; errors here do not fail the check.
	if chunked {
		for {
			sizeLine, err := br.ReadString('\n')
			if err != nil {
				return status, server, nil
			}
			n, err := strconv.ParseInt(strings.TrimSpace(sizeLine), 16, 64)
			if err != nil || n == 0 {
				br.ReadString('\n')
				return status, server, nil
			}
			if _, err := io.CopyN(io.Discard, br, n); err != nil {
				return status, server, nil
			}
			br.ReadString('\n')
		}
	}
	if length >= 0 {
		io.CopyN(io.Discard, br, int64(length))
		return status, server, nil
	}
	io.Copy(io.Discard, br) // no length: read to EOF (Connection: close)
	return status, server, nil
}

// checkSNIStaged is the staged SNI check: TCP dial, then TLS handshake
// with SNI, then (only on tls-ok, only if host != "") one HTTP GET as a
// front-check, then a baseline/control handshake with the baseline SNI
// on the same IP.
//
// baseline is a neutral SNI like "example.com"; "" means no SNI (an
// empty ServerName — the ClientHello carries no SNI extension). The
// control always runs: there is no "no control" value for baseline.
// Open is decided by the TARGET handshake alone (tls-alert/tls-ok =
// open); the control only rewrites Verdict to sni-blocked / ip-blocked
// / sni-allowed when it applies, and the staged verdict stays visible
// in Detail as staged=... .
func checkSNIStaged(ip, sni string, timeout time.Duration, baseline, host string) Result {
	return checkSNIStagedPort(ip, 0, sni, timeout, baseline, host)
}

// runBaseline does ONE fresh baseline handshake (TCP + TLS with the
// neutral SNI) on the same IP. No cache: a single wrong baseline must
// never decide the verdict of other SNIs (v7.1).
var baselineFn = runBaseline // seam for tests

func runBaseline(ip string, port int, baseline string, timeout time.Duration) string {
	var b stagedOutcome
	if port == 0 {
		b = stagedHandshake(ip, baseline, timeout)
	} else {
		b = stagedHandshakePort(ip, port, baseline, timeout)
	}
	if b.conn != nil {
		b.conn.Close()
	}
	return b.verdict
}

// checkSNIStagedPort is checkSNIStaged with an explicit port (0 = the
// package default sniPort, 443 in production). The fresh baseline runs in
// a goroutine IN PARALLEL with the main handshake, so it adds no wait.
func checkSNIStagedPort(ip string, port int, sni string, timeout time.Duration, baseline, host string) Result {
	start := time.Now()
	baseCh := make(chan string, 1)
	go func() { baseCh <- baselineFn(ip, port, baseline, timeout) }()
	var out stagedOutcome
	shownPort := 443
	if port == 0 {
		out = stagedHandshake(ip, sni, timeout)
	} else {
		out = stagedHandshakePort(ip, port, sni, timeout)
		shownPort = port
	}
	res := Result{IP: ip, Port: shownPort, Mode: "sni", Detail: "sni=" + sni + " staged=" + out.verdict}
	switch out.verdict {
	case "tls-ok":
		res.Open = true
		verdict := "tls-ok/sni-no-cert"
		if out.hasCert {
			if out.cn != "" {
				res.Detail += " cert=" + out.cn
			}
			if len(out.sans) > 0 {
				shown := out.sans
				extra := ""
				if len(out.sans) > 5 {
					shown = out.sans[:5]
					extra = fmt.Sprintf(" +%d more", len(out.sans)-5)
				}
				res.Detail += " sans=" + strings.Join(shown, ",") + extra
			}
			switch sanMatch(sni, out.sans) {
			case "match":
				verdict = "tls-ok/sni-match"
			case "wildcard":
				verdict = "tls-ok/sni-wildcard"
			default:
				verdict = "tls-ok/sni-mismatch"
			}
		}
		res.Verdict = verdict
		if host != "" {
			status, server, ferr := frontCheck(out.conn, host, timeout)
			if ferr != nil {
				res.Detail += fmt.Sprintf(" front-fail: %v", ferr)
			} else {
				res.Detail += fmt.Sprintf(" front-ok status=%d server=%s", status, server)
			}
		}
		out.conn.Close()
	case "tls-alert":
		// The server answered and refused the SNI: the path is open.
		res.Open = true
		res.Verdict = "tls-alert"
		res.Detail += " alert: " + out.alert
	default:
		// Every blocked stage: tcp-*, tls-timeout, tls-reset, tls-error.
		res.Open = false
		res.Verdict = out.verdict
		if out.err != nil {
			res.Detail += " err=" + out.err.Error()
		}
	}
	// Baseline/control: same IP, baseline SNI, TCP+handshake only.
	baseVerdict := <-baseCh
	if stagedLocal(out.verdict) {
		res.Verdict = "local-error"
	}
	if override, label := sniControlVerdict(out.verdict, baseVerdict); override != "" {
		res.Verdict = override
		res.Detail += " control=" + label
	} else {
		res.Detail += " control=" + label
	}
	res.Detail += " baseline=" + baseVerdict
	res.LatencyMs = time.Since(start).Milliseconds()
	return res
}

// sniStagedChecker builds a checker for SNI jobs using the staged check.
// baseline is the control SNI ("" = no SNI); host is the Host header
// for the front-check ("" = no front-check).
func sniStagedChecker(timeout time.Duration, baseline, host string) checker {
	return func(j job) Result {
		port := 0
		if j.port != 0 && j.port != 443 {
			port = j.port // 443 / unset = the package default (tests move it)
		}
		return checkSNIStagedPort(j.ip, port, j.sni, timeout, baseline, host)
	}
}

// loadCDNRanges reads data/cdn-ranges.txt (one CIDR per line, # =
// comment) and returns the CIDR strings in file order, deduplicated.
// Callers sample IPs from them with sampleRanges/expandCIDR; this only
// parses the list.
func loadCDNRanges(dataDir string) ([]string, error) {
	path := dataPath(dataDir, "cdn-ranges.txt")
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
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("no CIDRs in %s", path)
	}
	return dedupStrings(cidrs), nil
}
