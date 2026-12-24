package main

// dnsstability.go — repeated real DNS queries for the best open resolvers
// (v7.1). Only resolvers that answered cleanly in the sweep are re-tested:
// 3 real queries each, a fresh transaction ID every time, every reply
// validated. Honest limits: it measures this network, from here, now.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	dnsRepeatTries = 3
	dnsRepeatCap   = 200 // hard maximum: never more than 200 resolvers
)

// dnsTry is one validated attempt.
type dnsTry struct {
	outcome string // ok | mismatch | blockpage | timeout | malformed | error | local-error
	ms      int64
}

// dnsTryFn is a seam: tests replace it with scripted outcomes.
var dnsTryFn = dnsProbeTry

// dnsProbeTry sends ONE query (no retry, fresh ID from buildDNSQueryType) on
// a fresh socket and classifies the reply against the control.
func dnsProbeTry(ip, domain string, control controlSet, timeout time.Duration) dnsTry {
	client, err := newDNSClient(ip, timeout)
	if err != nil {
		if isLocalErr(err) {
			return dnsTry{outcome: "local-error"}
		}
		return dnsTry{outcome: "timeout"}
	}
	defer client.close()
	q := buildDNSQueryType(domain, 1, false)
	start := time.Now()
	client.conn.SetDeadline(time.Now().Add(timeout))
	if _, err := client.conn.Write(q); err != nil {
		if isLocalErr(err) {
			return dnsTry{outcome: "local-error"}
		}
		return dnsTry{outcome: "error"}
	}
	buf := make([]byte, 65535) // never truncate a big reply
	for {
		n, err := client.conn.Read(buf)
		if err != nil {
			ms := time.Since(start).Milliseconds()
			switch {
			case errors.Is(err, syscall.ECONNREFUSED):
				return dnsTry{"error", ms}
			case isLocalErr(err):
				return dnsTry{"local-error", ms}
			}
			return dnsTry{"timeout", ms}
		}
		// a stray datagram: wrong transaction ID or not a response
		if n < 12 || binary.BigEndian.Uint16(buf[:2]) != binary.BigEndian.Uint16(q[:2]) || buf[2]&0x80 == 0 {
			continue
		}
		ms := time.Since(start).Milliseconds()
		rep, perr := parseDNSResponseFull(buf[:n])
		if perr != nil {
			return dnsTry{"malformed", ms}
		}
		return dnsTry{classifyDNSTry(rep, control), ms}
	}
}

// classifyDNSTry maps a parsed reply to an outcome.
func classifyDNSTry(rep dnsReply, control controlSet) string {
	verdict, _ := dnsVerdict(rep, true, control, false)
	switch verdict {
	case "clean", "answered", "open-unverified":
		return "ok"
	case "blockpage":
		return "blockpage"
	case "hijacked":
		return "mismatch"
	}
	return "error" // refused, nxdomain, servfail, nodata...
}

// dnsClassOf: all 3 ok = stable, some = unstable, none = failed.
func dnsClassOf(ok, n int) string {
	switch {
	case n > 0 && ok == n:
		return "stable"
	case ok > 0:
		return "unstable"
	}
	return "failed"
}

// dnsStabilityFrom builds the Stability of one resolver from its tries.
func dnsStabilityFrom(tries []dnsTry) Stability {
	var lat []int64
	out := map[string]int{}
	failed := 0
	for _, t := range tries {
		if t.outcome == "ok" {
			lat = append(lat, t.ms)
		} else {
			failed++
			out[t.outcome]++
		}
	}
	st := computeStability(lat, failed)
	st.Ok = len(lat)
	st.Class = dnsClassOf(st.Ok, len(tries))
	if len(out) > 0 {
		st.Outcomes = out
	}
	return st
}

// rankDNS re-tests up to dnsRepeatCap clean/answered resolvers and ranks them.
// -repeat 1 (cfg.repeat < 2) turns it off; Ctrl+C stops it and keeps only
// the resolvers that were fully measured.
func rankDNS(open, all []Result, control controlSet, domain string, cfg scanConfig) {
	if cfg.repeat < 2 || wasInterrupted() {
		return
	}
	var idx []int
	for i, r := range open {
		if r.Mode == "dns" && (r.Verdict == "clean" || r.Verdict == "answered") {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return
	}
	sort.SliceStable(idx, func(a, b int) bool { return open[idx[a]].LatencyMs < open[idx[b]].LatencyMs })
	if len(idx) > dnsRepeatCap {
		idx = idx[:dnsRepeatCap]
	}
	fmt.Println(fa(fmt.Sprintf("رتبه‌بندی پایداری DNS: %d ریزالور × %d کوئری واقعی…", len(idx), dnsRepeatTries)))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, i := range idx {
		i := i
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			tries := make([]dnsTry, 0, dnsRepeatTries)
			for t := 0; t < dnsRepeatTries; t++ {
				if ctx.Err() != nil {
					return
				}
				if t > 0 {
					select {
					case <-time.After(150 * time.Millisecond):
					case <-ctx.Done():
						return
					}
				}
				tries = append(tries, dnsTryFn(open[i].IP, domain, control, cfg.timeout))
			}
			st := dnsStabilityFrom(tries)
			if st.Class == "failed" {
				st.ReplySize = &ReplySize{Direction: "reply-path-only", Query: replyQueryName, Class: "unknown", Reason: "skipped-dns-failed"}
			} else {
				m, ok := replyProbe(open[i].IP, cfg.timeout, func() bool { return ctx.Err() != nil })
				if !ok {
					return // interrupted: not fully measured, stays unranked
				}
				st.ReplySize = &m
			}
			open[i].Stability = &st
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		markInterrupted()
		fmt.Println(fa("قطع شد؛ فقط ریزالورهای کاملاً سنجیده‌شده رتبه می‌گیرند (ناقص)."))
	}
	byIP := map[string]*Stability{}
	for _, r := range open {
		if r.Stability != nil && r.Mode == "dns" {
			byIP[r.IP] = r.Stability
		}
	}
	for i := range all {
		if st := byIP[all[i].IP]; st != nil && all[i].Mode == "dns" {
			all[i].Stability = st
		}
	}
	sort.SliceStable(open, func(a, b int) bool { return stabilityLess(open[a].Stability, open[b].Stability) })
	rank := 0
	counts := map[string]int{}
	outs := map[string]int{}
	for i := range open {
		if open[i].Stability == nil {
			continue
		}
		rank++
		open[i].Rank = rank
		counts[open[i].Stability.Class]++
		for k, v := range open[i].Stability.Outcomes {
			outs[k] += v
		}
	}
	printDNSRanking(open, counts, outs)
}

func printDNSRanking(open []Result, counts, outs map[string]int) {
	fmt.Println(fa("\nده ریزالور برتر (به ترتیب: خطا، کلاس پاسخ، پراکندگی، میانه):"))
	n := 0
	for _, r := range open {
		if r.Stability == nil || n >= 10 {
			continue
		}
		n++
		mt := "-"
		if m := r.Stability.ReplySize; m != nil {
			mt = fmt.Sprintf("%s(max-reply=%dB)", m.Class, m.MaxReplyBytes)
		}
		fmt.Printf("%3d. %-16s %d/%d  median=%dms jitter=%.0fms score=%.0f %s reply-size=%s\n",
			r.Rank, r.IP, r.Stability.Ok, r.Stability.Samples, r.Stability.MedianMs, r.Stability.JitterMs, r.Stability.Score, r.Stability.Class, mt)
	}
	fmt.Printf("stable=%d unstable=%d failed=%d\n", counts["stable"], counts["unstable"], counts["failed"])
	if len(outs) > 0 {
		var parts []string
		for _, k := range sortedKeysByCount(outs) {
			parts = append(parts, fmt.Sprintf("%s=%d", k, outs[k]))
		}
		fmt.Println("failures: " + strings.Join(parts, " "))
	}
	mc := map[string]int{}
	for _, r := range open {
		if r.Stability != nil && r.Stability.ReplySize != nil {
			mc[r.Stability.ReplySize.Class]++
		}
	}
	fmt.Printf("largest-reply: large-ok=%d small-only=%d unknown=%d\n", mc["large-ok"], mc["small-only"], mc["unknown"])
	fmt.Println(fa("بزرگ‌ترین پاسخ دریافتی: فقط مسیر برگشت (پاسخ بزرگ ریزالور به ما) سنجیده شد، نه مسیر رفت. این MTU نیست و تکه‌تکه‌شدن را نمی‌بیند؛ فقط می‌گوید چه دیتاگرامی واقعاً رسید. کوئری ثابت: . DNSKEY با DO=1. بی‌جواب = unknown."))
	fmt.Println(fa("نکته: این سنجش فقط برای همین شبکه و همین لحظه است؛ قطعی نیست."))
}
