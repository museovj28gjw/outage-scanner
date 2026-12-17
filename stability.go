package main

// stability.go — v7 ranking by measured quality (loss, jitter, median
// latency), plus the copy-ready "best" output.

import (
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"
)

// Stability is the result of re-testing an open endpoint several times.
// Score formula (0–100, higher = better):
//
//	score = 100 − 2·loss% − 0.5·jitterMs − 0.05·medianMs   (min 0)
//
// but the ORDER is lexicographic: loss first, then jitter, then median.
// So a fast-but-flaky endpoint can never beat a slower stable one.
type Stability struct {
	Samples  int     `json:"samples"`
	LossPct  float64 `json:"loss_pct"`
	MedianMs int64   `json:"median_ms"`
	JitterMs float64 `json:"jitter_ms"`
	Score    float64 `json:"score"`
	// DNS stability (v7.1): successes out of Samples, outcome counts of the
	// failures (mismatch / blockpage / timeout / malformed / error) and the
	// class stable (all ok) / unstable (some) / failed (none).
	Ok       int            `json:"ok,omitempty"`
	Outcomes map[string]int `json:"outcomes,omitempty"`
	Class    string         `json:"class,omitempty"`
	// v7.2 (DNS only): largest reply that really arrived, see dnsreply.go
	ReplySize *ReplySize `json:"reply_size,omitempty"`
}

func computeStability(lat []int64, failed int) Stability {
	n := len(lat) + failed
	st := Stability{Samples: n}
	if n == 0 {
		return st
	}
	st.LossPct = 100 * float64(failed) / float64(n)
	if len(lat) > 0 {
		s := append([]int64(nil), lat...)
		sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
		st.MedianMs = s[len(s)/2]
		if len(s)%2 == 0 {
			st.MedianMs = (s[len(s)/2-1] + s[len(s)/2]) / 2
		}
		if len(lat) > 1 { // mean absolute difference of consecutive samples
			var sum float64
			for i := 1; i < len(lat); i++ {
				sum += math.Abs(float64(lat[i] - lat[i-1]))
			}
			st.JitterMs = sum / float64(len(lat)-1)
		}
	}
	st.Score = math.Max(0, 100-2*st.LossPct-0.5*st.JitterMs-0.05*float64(st.MedianMs))
	return st
}

// stabilityLess orders: loss, then jitter, then median.
func stabilityLess(a, b *Stability) bool {
	if a == nil || b == nil {
		return a != nil && b == nil
	}
	if a.LossPct != b.LossPct {
		return a.LossPct < b.LossPct
	}
	// DNS only (both have a reply-size result): large-ok > small-only >
	// unknown. IP/SNI results have none, so their order is unchanged.
	if a.ReplySize != nil && b.ReplySize != nil {
		if ra, rb := replyClassRank(a.ReplySize), replyClassRank(b.ReplySize); ra != rb {
			return ra < rb
		}
	}
	if a.JitterMs != b.JitterMs {
		return a.JitterMs < b.JitterMs
	}
	return a.MedianMs < b.MedianMs
}

// repeatCheck re-runs the checker for one open result and records stability.
func repeatCheck(check checker, j job, first Result, n int, gap time.Duration) Stability {
	lat := []int64{first.LatencyMs}
	failed := 0
	for i := 1; i < n; i++ {
		time.Sleep(gap)
		r := safeCheck(check, j)
		if r.Open {
			lat = append(lat, r.LatencyMs)
		} else {
			failed++
		}
	}
	return computeStability(lat, failed)
}

// rankOpen re-tests the best `cap` open results (by first latency) and
// ranks them. Others keep no stability data ("رتبه‌بندی‌نشده").
func rankOpen(open []Result, cfg scanConfig, check checker, repeat, capN int, gap time.Duration) {
	if repeat < 2 || len(open) == 0 || check == nil {
		return
	}
	idx := make([]int, len(open))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return open[idx[a]].LatencyMs < open[idx[b]].LatencyMs })
	if len(idx) > capN {
		idx = idx[:capN]
	}
	fmt.Println(fa(fmt.Sprintf("رتبه‌بندی پایداری: %d بررسی تکراری برای %d مورد برتر…", repeat-1, len(idx))))
	done := make(chan struct{}, len(idx))
	sem := make(chan struct{}, 16)
	for _, i := range idx {
		i := i
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; done <- struct{}{} }()
			if wasInterrupted() {
				return
			}
			j := job{ip: open[i].IP, port: open[i].Port, provider: open[i].Provider, domain: "", sni: ""}
			if open[i].Mode == "sni" {
				j.sni = sniFromDetail(open[i].Detail)
			}
			st := repeatCheck(check, j, open[i], repeat, gap)
			open[i].Stability = &st
		}()
	}
	for range idx {
		<-done
	}
	sort.SliceStable(open, func(a, b int) bool { return stabilityLess(open[a].Stability, open[b].Stability) })
	rank := 0
	for i := range open {
		if open[i].Stability != nil {
			rank++
			open[i].Rank = rank
		}
	}
}

// sniFromDetail extracts "sni=<name>" from a Detail string.
func sniFromDetail(d string) string {
	k := strings.Index(d, "sni=")
	if k < 0 {
		return ""
	}
	rest := d[k+4:]
	if e := strings.IndexAny(rest, " ,;)"); e >= 0 {
		rest = rest[:e]
	}
	return rest
}

// bestLine builds ONE ASCII copy-ready line for a result.
func bestLine(r Result) string {
	switch r.Mode {
	case "sni":
		if s := sniFromDetail(r.Detail); s != "" {
			return r.IP + " " + s
		}
		return r.IP
	case "dns":
		return r.IP
	}
	if r.Port != 0 && r.Port != 443 {
		return fmt.Sprintf("%s:%d", r.IP, r.Port)
	}
	return r.IP
}

var bestN = 20

// bestList picks the top n results: ranked first, then clean DNS, then fastest.
func bestList(open []Result, n int) []Result {
	l := append([]Result(nil), open...)
	sort.SliceStable(l, func(i, j int) bool {
		a, b := l[i], l[j]
		if (a.Stability != nil) != (b.Stability != nil) {
			return a.Stability != nil
		}
		if a.Stability != nil {
			return stabilityLess(a.Stability, b.Stability)
		}
		if (a.Verdict == "clean") != (b.Verdict == "clean") {
			return a.Verdict == "clean"
		}
		return a.LatencyMs < b.LatencyMs
	})
	if len(l) > n {
		l = l[:n]
	}
	return l
}

// emitBest prints the ASCII copy-ready block and writes <out>-best.txt.
func emitBest(open []Result, cfg scanConfig, out string) {
	l := bestList(open, bestN)
	if len(l) == 0 {
		return
	}
	var b strings.Builder
	for _, r := range l {
		b.WriteString(bestLine(r))
		b.WriteString("\n")
	}
	fmt.Println("\n--- best (copy-ready) ---")
	fmt.Print(b.String())
	fmt.Println("--- end ---")
	if err := os.WriteFile(out+"-best.txt", []byte(b.String()), 0o644); err != nil {
		fmt.Fprint(os.Stderr, fa(fmt.Sprintf("نتوانستم %s را بنویسم: %v\n", out+"-best.txt", err)))
	} else {
		fmt.Println(fa(fmt.Sprintf("همین فهرست در %s-best.txt هم ذخیره شد", out)))
	}
}
