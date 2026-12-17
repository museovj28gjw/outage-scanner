package main

// dnsreply.go — "largest DNS reply received" test for open resolvers
// (v7.2), part of the DNS test (not a new feature).
//
// What it measures: the biggest UDP datagram that really ARRIVED from the
// resolver for one fixed, public, large-answer query. It is NOT an MTU
// measurement and says nothing about fragmentation: a normal UDP socket
// cannot see whether a packet was fragmented (the kernel reassembles it).
// It measures ONLY the return path (big reply resolver → us); the forward
// path (a big query going out) is not measured.
//
// The query: ". DNSKEY" with DO=1 — the root zone's DNSKEY set plus its
// signatures, a public name every validating-capable resolver can answer
// and normally a reply well above 1232 bytes. (Expected, NOT verified on a
// live network from here: the real size depends on the root zone today.)
// The same single query goes to every resolver. EDNS buffer sizes are
// tried downward 4096 → 1232 → 512 (at most 3 queries per resolver) and
// the first valid reply ends the test.

import (
	"encoding/binary"
	"errors"
	"syscall"
	"time"
)

// replyLargeBytes: a valid, untruncated reply of at least this many bytes
// counts as "large" (the usual DNS "safe" UDP size).
const replyLargeBytes = 1232

var replyLadder = []int{4096, 1232, 512}

const replyQueryName = ". DNSKEY DO=1 AD=1"

// ReplySize is the per-resolver result.
type ReplySize struct {
	Direction      string `json:"direction"`        // always "reply-path-only"
	Query          string `json:"query"`            // the fixed query used
	Class          string `json:"class"`            // large-ok | small-only | unknown
	MaxReplyBytes  int    `json:"max_reply_bytes"`  // largest valid reply datagram received
	MaxReplyBuffer int    `json:"max_reply_buffer"` // EDNS buffer advertised for it
	Queries        int    `json:"queries"`
	Reason         string `json:"reason,omitempty"`
}

// replyStep is the outcome of one query.
type replyStep struct {
	kind  string // valid | formerr | timeout | local-error | malformed | rcode
	size  int    // reply datagram bytes (valid)
	tc    bool   // TC=1
	buf   int    // advertised EDNS buffer
	rcode int
}

// replyStepFn is a seam for tests.
var replyStepFn = replyProbeStep

// fullRcode returns the header RCODE combined with the extended RCODE of
// the OPT record (BADVERS = 16 lives there). ok=false on a broken packet.
func fullRcode(b []byte) (int, bool) {
	if len(b) < 12 {
		return 0, false
	}
	rc := int(b[3] & 0x0f)
	qd := int(binary.BigEndian.Uint16(b[4:6]))
	an := int(binary.BigEndian.Uint16(b[6:8]))
	ns := int(binary.BigEndian.Uint16(b[8:10]))
	ar := int(binary.BigEndian.Uint16(b[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := readDNSName(b, off)
		if err != nil {
			return rc, false
		}
		off = n + 4
	}
	for i := 0; i < an+ns+ar; i++ {
		_, n, err := readDNSName(b, off)
		if err != nil || n+10 > len(b) {
			return rc, false
		}
		typ := binary.BigEndian.Uint16(b[n : n+2])
		if typ == 41 && i >= an+ns {
			return rc | int(b[n+4])<<4, true
		}
		off = n + 10 + int(binary.BigEndian.Uint16(b[n+8:n+10]))
	}
	return rc, true
}

// replyProbeStep sends ONE query (no retry, fresh ID) and validates the
// reply: matching ID, QR=1 and — except for FORMERR — the same question
// back. Unrelated datagrams are ignored until the timeout.
func replyProbeStep(ip string, buf int, timeout time.Duration) replyStep {
	st := replyStep{buf: buf}
	client, err := newDNSClient(ip, timeout)
	if err != nil {
		st.kind = "timeout"
		if isLocalErr(err) {
			st.kind = "local-error"
		}
		return st
	}
	defer client.close()
	q := buildReplyProbeQuery(buf)
	_, qn, _ := readDNSName(q, 12)
	qEnd := qn + 4
	client.conn.SetDeadline(time.Now().Add(timeout))
	if _, err := client.conn.Write(q); err != nil {
		st.kind = "timeout"
		if isLocalErr(err) {
			st.kind = "local-error"
		}
		return st
	}
	rb := make([]byte, 65535) // never cut a big reply short
	for {
		n, err := client.conn.Read(rb)
		if err != nil {
			switch {
			case isLocalErr(err):
				st.kind = "local-error"
			case errors.Is(err, syscall.ECONNREFUSED):
				st.kind = "rcode" // ICMP refused: nobody listens
			default:
				st.kind = "timeout"
			}
			return st
		}
		r := rb[:n]
		if n < 12 || binary.BigEndian.Uint16(r[:2]) != binary.BigEndian.Uint16(q[:2]) || r[2]&0x80 == 0 {
			continue // other transaction / not a response
		}
		rc, ok := fullRcode(r)
		if r[3]&0x0f == 1 || rc == 16 { // FORMERR or BADVERS: EDNS not accepted
			st.kind, st.rcode = "formerr", rc
			return st
		}
		if n < qEnd || binary.BigEndian.Uint16(r[4:6]) != 1 || string(r[12:qEnd]) != string(q[12:qEnd]) {
			continue // the question back is not the one we sent
		}
		if !ok {
			st.kind = "malformed"
			return st
		}
		if _, perr := parseDNSResponseFull(r); perr != nil {
			st.kind = "malformed"
			return st
		}
		if rc != 0 {
			st.kind, st.rcode = "rcode", rc // REFUSED, SERVFAIL...: tells nothing about size
			return st
		}
		st.kind, st.size, st.tc = "valid", n, r[2]&0x02 != 0
		return st
	}
}

// buildReplyProbeQuery sets AD for the reply-size probe only. Ordinary DNS
// queries keep the builder's RD-only flags. Without AD, public resolvers
// answer root DNSKEY with 936B (small-only); with RD+AD, 1404B (large-ok),
// measured 2026-12-17 on Sweden server against 5 public resolvers.
func buildReplyProbeQuery(buf int) []byte {
	q := buildDNSQueryTypeEDNS(".", 48, true, buf)
	q[3] |= 0x20 // AD
	return q
}

// replyProbe runs the descending ladder for one resolver (≤3 queries).
// ok=false means it was interrupted (the resolver is then not ranked).
func replyProbe(ip string, timeout time.Duration, stop func() bool) (ReplySize, bool) {
	var steps []replyStep
	for _, b := range replyLadder {
		if stop() {
			return ReplySize{}, false
		}
		s := replyStepFn(ip, b, timeout)
		steps = append(steps, s)
		if s.kind != "timeout" { // a reply (any kind) or a local problem ends it
			break
		}
	}
	return classifyReply(steps), true
}

// classifyReply is pure (unit-tested).
//
//	large-ok  : a valid, untruncated reply of ≥ 1232 bytes arrived.
//	small-only: a valid reply arrived but it was < 1232 bytes, or TC=1, or
//	            the big size timed out while a smaller one was answered.
//	unknown   : nothing usable: all silent, FORMERR/BADVERS (EDNS refused),
//	            a local error, a broken reply, or an error rcode such as
//	            REFUSED/SERVFAIL (those say nothing about reply size).
//	Silence is "unknown" — never "closed", never "small-only" by itself.
func classifyReply(steps []replyStep) ReplySize {
	r := ReplySize{Direction: "reply-path-only", Query: replyQueryName, Queries: len(steps)}
	var valid, large, timedOut, tc bool
	reason := "no-reply"
	for _, s := range steps {
		switch s.kind {
		case "valid":
			valid = true
			if s.size > r.MaxReplyBytes {
				r.MaxReplyBytes, r.MaxReplyBuffer = s.size, s.buf
			}
			if s.tc {
				tc = true
			} else if s.size >= replyLargeBytes {
				large = true
			}
		case "timeout":
			timedOut = true
		case "formerr":
			reason = "edns-rejected"
		case "local-error":
			reason = "local-error"
		case "malformed":
			reason = "malformed-reply"
		case "rcode":
			reason = "error-rcode-" + itoa(s.rcode)
		}
	}
	switch {
	case large:
		r.Class = "large-ok"
	case valid:
		r.Class = "small-only"
		switch {
		case tc:
			r.Reason = "truncated-TC=1"
		case timedOut:
			r.Reason = "bigger-size-timed-out-smaller-answered"
		default:
			r.Reason = "reply-below-1232"
		}
	default:
		r.Class, r.Reason = "unknown", reason
	}
	return r
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

// replyClassRank orders the classes for the DNS ranking:
// large-ok (0) above small-only (1) above unknown (2).
func replyClassRank(r *ReplySize) int {
	switch r.Class {
	case "large-ok":
		return 0
	case "small-only":
		return 1
	}
	return 2
}
