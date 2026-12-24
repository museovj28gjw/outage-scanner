package main

// engine.go — the scan engine (v7): worker pool with an adaptive
// concurrency gate, one interrupt flag for the whole run (B4), a verdict
// spool that keeps memory bounded (B10), live statistics (item 5) and the
// protected, streaming finish().

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// Output with a live status line
// ---------------------------------------------------------------------------

var (
	outMu       sync.Mutex
	statusShown bool
)

// printOut prints one finished line; a live status line on screen is
// cleared first so the two never mix.
func printOut(s string) {
	outMu.Lock()
	defer outMu.Unlock()
	if statusShown {
		fmt.Print("\r\x1b[K")
		statusShown = false
	}
	fmt.Println(s)
}

// printStatus shows the live progress: one updating line on a real
// terminal, an ordinary line otherwise.
func printStatus(s string) {
	outMu.Lock()
	defer outMu.Unlock()
	if isTerminalFile(os.Stdout) {
		fmt.Print("\r\x1b[K" + s)
		statusShown = true
		return
	}
	fmt.Println(s)
}

// endStatus finishes the live line with a newline.
func endStatus() {
	outMu.Lock()
	defer outMu.Unlock()
	if statusShown {
		fmt.Println()
		statusShown = false
	}
}

// fnum renders a number with Persian digits (display text only: IPs, ports
// and milliseconds stay Latin).
func fnum(n int64) string { return toPersianDigits(fmt.Sprint(n)) }

// ---------------------------------------------------------------------------
// Live statistics
// ---------------------------------------------------------------------------

const recentWindow = 1000

// liveStats is updated by the single collector goroutine and read by the
// progress printer through atomics.
type liveStats struct {
	total     int64
	done      atomic.Int64
	open      atomic.Int64
	localErr  atomic.Int64
	recentN   atomic.Int64
	recentOK  atomic.Int64
	start     time.Time
	ring      [recentWindow]bool
	ringPos   int
	ringFull  bool
	everOpen  atomic.Int64 // v8: read by TUI snapshot concurrently
	lastAlarm time.Time
}

func newLiveStats(total int) *liveStats { return &liveStats{total: int64(total), start: time.Now()} }

// add records one result (collector goroutine only).
func (s *liveStats) add(r Result) {
	s.done.Add(1)
	if r.Open {
		s.open.Add(1)
		s.everOpen.Store(1)
	}
	if r.Verdict == "local-error" {
		s.localErr.Add(1)
		return // does not count as success or failure
	}
	if s.ringFull && s.ring[s.ringPos] {
		s.recentOK.Add(-1)
	}
	s.ring[s.ringPos] = r.Open
	if r.Open {
		s.recentOK.Add(1)
	}
	s.ringPos++
	if s.ringPos == recentWindow {
		s.ringPos = 0
		s.ringFull = true
	}
	if !s.ringFull {
		s.recentN.Store(int64(s.ringPos))
	} else {
		s.recentN.Store(recentWindow)
	}
}

// networkDownSuspected: it worked before, and the last 500 probes found nothing.
func (s *liveStats) networkDownSuspected() bool {
	return s.everOpen.Load() > 0 && s.recentN.Load() >= 500 && s.recentOK.Load() == 0
}

func (s *liveStats) line() string {
	done := s.done.Load()
	elapsed := time.Since(s.start).Seconds()
	speed := 0.0
	if elapsed > 0 {
		speed = float64(done) / elapsed
	}
	pct := 0.0
	if s.total > 0 {
		pct = 100 * float64(done) / float64(s.total)
	}
	eta := "—"
	if speed > 0 && s.total > done {
		eta = formatFullScanDuration(time.Duration(float64(s.total-done)/speed) * time.Second)
	}
	succAll, succRecent := 0.0, 0.0
	if done > 0 {
		succAll = 100 * float64(s.open.Load()) / float64(done)
	}
	if n := s.recentN.Load(); n > 0 {
		succRecent = min(100, 100*float64(s.recentOK.Load())/float64(n))
	}
	txt := fmt.Sprintf("... %s از %s (%s٪) — باز: %s — موفقیت: %s٪ (۱۰۰۰ آخر: %s٪) — %s در ثانیه — مانده: %s",
		fnum(done), fnum(s.total), toPersianDigits(fmt.Sprintf("%.0f", pct)), fnum(s.open.Load()),
		toPersianDigits(fmt.Sprintf("%.1f", succAll)), toPersianDigits(fmt.Sprintf("%.1f", succRecent)),
		toPersianDigits(fmt.Sprintf("%.0f", speed)), eta)
	if le := s.localErr.Load(); le > 0 {
		txt += fmt.Sprintf(" — خطای محلی: %s", fnum(le))
	}
	return fa(txt)
}

// progressEvery is how often the live line is refreshed (a variable so
// tests can make it fast).
var progressEvery = 3 * time.Second

// ---------------------------------------------------------------------------
// Verdict spool (B10): non-open results beyond maxMemVerdicts go to a
// temp JSONL file instead of RAM; finish() streams them into the
// -verdicts.json array.
// ---------------------------------------------------------------------------

var maxMemVerdicts = 50000

type verdictSpool struct {
	mu sync.Mutex
	f  *os.File
	w  *bufio.Writer
	n  int
}

var spool verdictSpool

func (sp *verdictSpool) write(r Result) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.f == nil {
		f, err := os.CreateTemp("", "outage-verdicts-*.jsonl")
		if err != nil {
			return // best effort: the counts are still kept
		}
		sp.f = f
		sp.w = bufio.NewWriterSize(f, 64*1024)
	}
	data, err := json.Marshal(r)
	if err != nil {
		return
	}
	sp.w.Write(data)
	sp.w.WriteByte('\n')
	sp.n++
}

// drain calls fn for every spooled result, then deletes the spool.
func (sp *verdictSpool) drain(fn func(Result)) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.f == nil {
		return
	}
	sp.w.Flush()
	sp.f.Seek(0, 0)
	sc := bufio.NewScanner(sp.f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		var r Result
		if json.Unmarshal(sc.Bytes(), &r) == nil {
			fn(r)
		}
	}
	name := sp.f.Name()
	sp.f.Close()
	os.Remove(name)
	sp.f, sp.w, sp.n = nil, nil, 0
}

// lastPass remembers the verdict counts of the most recent pass, so
// printVerdicts stays right even when part of the results was spooled.
var lastPass struct {
	mu      sync.Mutex
	counts  map[string]int
	total   int
	spilled int
}

func verdictKey(r Result) string {
	v := r.Verdict
	if v == "" {
		if r.Open {
			v = "open"
		} else {
			v = "closed"
		}
	}
	return v
}

// ---------------------------------------------------------------------------
// The scan engine
// ---------------------------------------------------------------------------

// runJobs runs every job through the checker with a worker pool,
// an optional rate limit, and live progress. Returns the open results.
func runJobs(jobs []job, cfg scanConfig, check checker) ([]Result, []Result, int) {
	open, all := runJobsCollect(jobs, cfg, check)
	lastPass.mu.Lock()
	total := lastPass.total
	lastPass.mu.Unlock()
	if total < len(all) {
		total = len(all)
	}
	return open, all, total
}

// rateTicker returns a tick channel that fires cfg.rate times per second
// (the -rate limiter), or nil when -rate is not set (unlimited).
func rateTicker(cfg scanConfig) (<-chan time.Time, func()) {
	if cfg.rate <= 0 {
		return nil, func() {}
	}
	d := time.Second / time.Duration(cfg.rate)
	if d <= 0 {
		d = time.Nanosecond
	}
	t := time.NewTicker(d)
	return t.C, t.Stop
}

// safeCheck runs one check; a panic inside it becomes an "error" result
// instead of killing a long scan.
func safeCheck(check checker, j job) (r Result) {
	defer func() {
		if p := recover(); p != nil {
			r = Result{IP: j.ip, Port: j.port, Mode: "error", Verdict: "error", Detail: fmt.Sprintf("panic در بررسی: %v", p)}
		}
	}()
	return check(j)
}

// runJobsCollect runs the jobs and returns the open results plus the
// results kept for the verdicts file (all open ones and, up to
// maxMemVerdicts, the others; the rest sits in the spool).
func runJobsCollect(jobs []job, cfg scanConfig, check checker) ([]Result, []Result) {
	lastPass.mu.Lock()
	lastPass.counts = map[string]int{}
	lastPass.total, lastPass.spilled = 0, 0
	lastPass.mu.Unlock()
	if wasInterrupted() {
		return nil, nil // B4: no new pass after Ctrl+C
	}
	if cfg.workers < 1 {
		cfg.workers = 1
	}
	workers := capWorkers(cfg.workers)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	gate := newAdaptiveGate(workers)
	jobsCh := make(chan job)
	resultsCh := make(chan Result)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobsCh {
				gate.acquire()
				r := safeCheck(check, j)
				gate.report(r.Verdict == "local-error")
				gate.release()
				resultsCh <- r
			}
		}()
	}

	tick, stopTick := rateTicker(cfg)
	go func() {
		defer stopTick()
		defer close(jobsCh)
		for _, j := range jobs {
			if uiStop != nil && uiStop() {
				return
			}
			if tick != nil {
				select {
				case <-tick:
				case <-ctx.Done():
					return
				}
			}
			select {
			case jobsCh <- j:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	stats := newLiveStats(len(jobs))
	if uiProgress != nil {
		uiProgress(stats) // v8: TUI polls this pointer
	}
	stopProgress := make(chan struct{})
	progressDone := make(chan struct{})
	go func() {
		defer close(progressDone)
		t := time.NewTicker(progressEvery)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if uiProgress != nil {
					uiProgress(stats)
				} else {
					printStatus(stats.line())
				}
			case <-stopProgress:
				return
			}
		}
	}()

	var open, all []Result
	counts := map[string]int{}
	total, spilled := 0, 0
	lastWarn := time.Time{}
	for r := range resultsCh {
		total++
		counts[verdictKey(r)]++
		stats.add(r)
		if r.Open {
			open = append(open, r)
			all = append(all, r)
			if uiFind != nil {
				uiFind(r)
			}
			if uiProgress == nil {
				prov := ""
				if r.Provider != "" {
					prov = " {" + r.Provider + "}"
				}
				printOut(fmt.Sprintf("OPEN  %s:%d  %dms  [%s]%s %s", r.IP, r.Port, r.LatencyMs, r.Mode, prov, r.Detail))
			}
		} else if len(all) < maxMemVerdicts {
			all = append(all, r)
		} else {
			spool.write(r)
			spilled++
		}
		if stats.networkDownSuspected() && time.Since(lastWarn) > time.Minute {
			lastWarn = time.Now()
			if uiWarn != nil {
				uiWarn("هشدار: اتصال خودت قطع به‌نظر می‌رسد")
			}
			if uiProgress == nil {
				printOut(fa("هشدار: ۵۰۰ بررسی آخر هیچ بازی نداشت، در حالی که قبلاً داشتیم — شاید اینترنت خودت قطع شده است."))
			}
		}
	}
	close(stopProgress)
	<-progressDone
	endStatus()
	if le := stats.localErr.Load(); le > 0 {
		if uiProgress == nil {
			printOut(fa(fmt.Sprintf("هشدار: %s بررسی به‌خاطر محدودیت سوکت/فایل روی همین دستگاه انجام نشد (حکم local-error)؛ در آمار «بسته/مسدود» نیامده‌اند. تعداد همزمانی به %s کم شد.", fnum(le), fnum(int64(gate.currentLimit())))))
		}
	}
	lastPass.mu.Lock()
	lastPass.counts, lastPass.total, lastPass.spilled = counts, total, spilled
	lastPass.mu.Unlock()
	if ctx.Err() != nil {
		markInterrupted()
		if uiProgress == nil {
			printOut(fa("قطع شد؛ نتیجه‌ی بخش انجام‌شده ذخیره می‌شود (ناقص است)."))
		}
	}
	return open, all
}

// ---------------------------------------------------------------------------
// finish: stamp, protect the save from a second Ctrl+C, write the files
// ---------------------------------------------------------------------------

func stampResult(r *Result, cfg scanConfig, ts string) {
	if cfg.vantage != "" {
		r.Vantage = cfg.vantage
	}
	r.TS = ts
	if cfg.tag != "" {
		r.Tag = cfg.tag
	}
}

// finish prints the short summary and saves the result files:
// <out>.json (open results), <out>-verdicts.json (EVERY verdict, written
// as a stream so memory stays flat) and <out>-best.txt (copy-ready top list).
func finish(open, all []Result, total int, cfg scanConfig) {
	// A second Ctrl+C while saving must not kill the process.
	sigc := make(chan os.Signal, 4)
	signal.Notify(sigc, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigc)
	doneFin := make(chan struct{})
	defer close(doneFin)
	go func() {
		for {
			select {
			case <-sigc:
				fmt.Fprintln(os.Stderr, fa("در حال ذخیره‌ی نتیجه‌ها… (لطفاً صبر کن)"))
			case <-doneFin:
				return
			}
		}
	}()

	ts := time.Now().UTC().Format(time.RFC3339)
	for i := range all {
		stampResult(&all[i], cfg, ts)
	}
	for i := range open {
		stampResult(&open[i], cfg, ts)
	}
	if cfg.repeat >= 2 && cfg.rankCheck != nil && !wasInterrupted() {
		rankOpen(open, cfg, cfg.rankCheck, cfg.repeat, 200, 200*time.Millisecond)
	}
	interrupted := wasInterrupted()
	head := fmt.Sprintf("\nتمام شد: %d بررسی، %d باز.", total, len(open))
	if interrupted {
		head = fmt.Sprintf("\nقطع شد (نتیجه ناقص است): %d بررسی انجام شد، %d باز.", total, len(open))
	}
	fmt.Println(fa(head))
	for _, r := range open {
		if r.Provider != "" {
			fmt.Println(fa(fmt.Sprintf("باز: %s:%d — مال %s (%d ms)", r.IP, r.Port, r.Provider, r.LatencyMs)))
		}
	}
	out := strings.TrimSuffix(strings.TrimSpace(cfg.out), ".json")
	if out == "" {
		out = "results"
	}
	if err := saveJSON(out+".json", open); err != nil {
		fmt.Fprint(os.Stderr, fa(fmt.Sprintf("نتوانستم %s را بنویسم: %v\n", out+".json", err)))
	} else {
		fmt.Print(fa(fmt.Sprintf("نتیجه‌های باز (%d از %d) در %s.json ذخیره شد\n", len(open), total, out)))
	}
	n, err := writeVerdictsStream(out+"-verdicts.json", all, cfg, ts)
	if err != nil {
		fmt.Fprint(os.Stderr, fa(fmt.Sprintf("نتوانستم %s را بنویسم: %v\n", out+"-verdicts.json", err)))
	} else {
		fmt.Print(fa(fmt.Sprintf("همه‌ی %d رأی در %s-verdicts.json ذخیره شد\n", n, out)))
	}
	emitBest(open, cfg, out)
	if interrupted {
		fmt.Println(fa("یادآوری: این اسکن نیمه‌کاره قطع شده؛ نتیجه فقط مال بخش انجام‌شده است."))
	}
}

// writeVerdictsStream writes the verdicts array element by element (the
// in-memory part first, then the spool), never holding it all in RAM.
func writeVerdictsStream(path string, all []Result, cfg scanConfig, ts string) (int, error) {
	f, err := os.Create(path)
	if err != nil {
		spool.drain(func(Result) {}) // do not leak the temp file
		return 0, err
	}
	w := bufio.NewWriterSize(f, 64*1024)
	count := 0
	w.WriteString("[")
	emit := func(r Result) error {
		data, merr := json.MarshalIndent(r, "  ", "  ")
		if merr != nil {
			return merr
		}
		if count > 0 {
			w.WriteString(",")
		}
		w.WriteString("\n  ")
		w.Write(data)
		count++
		return nil
	}
	var werr error
	for _, r := range all {
		if werr = emit(r); werr != nil {
			break
		}
	}
	spool.drain(func(r Result) {
		if werr != nil {
			return
		}
		stampResult(&r, cfg, ts)
		werr = emit(r)
	})
	if count > 0 {
		w.WriteString("\n")
	}
	w.WriteString("]\n")
	if ferr := w.Flush(); werr == nil {
		werr = ferr
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return count, werr
}

// printVerdicts prints a count of each verdict across ALL results of the
// last pass (open and closed), so a sweep shows clean vs hijacked vs filtered.
func printVerdicts(all []Result) {
	counts := map[string]int{}
	lastPass.mu.Lock()
	if lastPass.spilled > 0 && lastPass.counts != nil {
		for k, v := range lastPass.counts {
			counts[k] = v
		}
	}
	lastPass.mu.Unlock()
	if len(counts) == 0 {
		for _, r := range all {
			counts[verdictKey(r)]++
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("Verdicts: ")
	for i, k := range keys {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s=%d", k, counts[k])
	}
	fmt.Println(b.String())
}
