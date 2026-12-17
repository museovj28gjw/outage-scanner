package main

// robust.go — shared helpers for the v7 bug fixes: local (our own) socket
// errors, HTTP header parsing, Termux detection, menu input
// normalisation, output-path checks, the interrupt flag and an adaptive
// concurrency gate.

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// Local errors (B2): a failure caused by THIS machine (no free file
// descriptors, no buffers, no free local port) says nothing about the target.
// ---------------------------------------------------------------------------

// isLocalErr reports whether err comes from the local machine (EMFILE and
// friends) and so must never be reported as "closed" or "blocked".
func isLocalErr(err error) bool {
	if err == nil {
		return false
	}
	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, syscall.EADDRNOTAVAIL} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// localErrBackoff is how long to wait before retrying after a local error.
// A variable so tests can make it instant.
var localErrBackoff = []time.Duration{50 * time.Millisecond, 200 * time.Millisecond, 600 * time.Millisecond}

// retryLocal runs fn; while it returns a local error it waits and retries
// (up to len(localErrBackoff) times). The last result is returned.
func retryLocal(fn func() error) error {
	err := fn()
	for i := 0; i < len(localErrBackoff) && isLocalErr(err); i++ {
		time.Sleep(localErrBackoff[i])
		err = fn()
	}
	return err
}

// ---------------------------------------------------------------------------
// HTTP header parsing (B6)
// ---------------------------------------------------------------------------

// parseContentLength reads a "Content-Length: N" header line in any letter
// case. ok is false when the line is not that header or the value is not a
// sane non-negative number.
func parseContentLength(line string) (n int, ok bool) {
	name, val, found := strings.Cut(line, ":")
	if !found || !strings.EqualFold(strings.TrimSpace(name), "content-length") {
		return 0, false
	}
	v, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

// ---------------------------------------------------------------------------
// Platform detection + safe defaults (item 5)
// ---------------------------------------------------------------------------

// isTermux reports whether we run inside Termux (an Android phone).
func isTermux() bool {
	if os.Getenv("OUTAGE_TERMUX") == "1" {
		return true
	}
	if os.Getenv("OUTAGE_TERMUX") == "0" {
		return false
	}
	return os.Getenv("TERMUX_VERSION") != "" ||
		strings.Contains(os.Getenv("PREFIX"), "com.termux") ||
		strings.Contains(os.Getenv("HOME"), "com.termux")
}

// platformLimits are the menu defaults and hard caps for the device.
type platformLimits struct {
	Workers int
	Rate    int // default checks per second
	Timeout time.Duration
	MaxRate int // hard cap for the menu
	MaxWork int
	Repeat  int // stability re-tests per open result
}

func currentLimits() platformLimits {
	if isTermux() {
		return platformLimits{Workers: 40, Rate: 80, Timeout: 3 * time.Second, MaxRate: 300, MaxWork: 120, Repeat: 4}
	}
	return platformLimits{Workers: 100, Rate: 300, Timeout: 2 * time.Second, MaxRate: 1000, MaxWork: 2000, Repeat: 5}
}

// ---------------------------------------------------------------------------
// Menu input normalisation (B11)
// ---------------------------------------------------------------------------

// normalizeInput makes typed text safe for numbers, ports and CIDRs:
// Persian/Arabic digits become Latin, the Persian comma and semicolon become
// ",", and surrounding space/quotes are removed.
func normalizeInput(s string) string {
	s = toLatinDigits(s)
	s = strings.NewReplacer("،", ",", "؛", ",", ";", ",", "٫", ".", "‌", "").Replace(s)
	return strings.Trim(strings.TrimSpace(s), "\"'")
}

// ---------------------------------------------------------------------------
// Output path check (B1)
// ---------------------------------------------------------------------------

// checkOutDir verifies that files with this prefix can be created, using a
// unique temporary file — an existing results file is never touched.
func checkOutDir(out string) error {
	out = strings.TrimSuffix(strings.TrimSpace(out), ".json")
	if out == "" {
		out = "results"
	}
	dir := filepath.Dir(out)
	if fi, err := os.Stat(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("پوشه‌ی خروجی وجود ندارد: %s", dir)
		}
		return fmt.Errorf("پوشه‌ی خروجی قابل بررسی نیست: %v", err)
	} else if !fi.IsDir() {
		return fmt.Errorf("مسیر خروجی پوشه نیست: %s", dir)
	}
	f, err := os.CreateTemp(dir, ".outage-write-test-*")
	if err != nil {
		return fmt.Errorf("در پوشه‌ی %s نمی‌شود فایل ساخت (فقط‌خواندنی است؟): %v", dir, err)
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return nil
}

// existingOutputs lists result files that already exist for this prefix.
func existingOutputs(out string) []string {
	out = strings.TrimSuffix(strings.TrimSpace(out), ".json")
	if out == "" {
		out = "results"
	}
	var found []string
	for _, p := range []string{out + ".json", out + "-verdicts.json"} {
		if _, err := os.Stat(p); err == nil {
			found = append(found, p)
		}
	}
	return found
}

// ---------------------------------------------------------------------------
// Interrupt flag (B4): one flag for the whole run, so an interrupted pass
// is never followed by another pass.
// ---------------------------------------------------------------------------

var interruptedFlag atomic.Bool

func markInterrupted()  { interruptedFlag.Store(true) }
func resetInterrupted() { interruptedFlag.Store(false) }
func wasInterrupted() bool {
	return interruptedFlag.Load()
}

// ---------------------------------------------------------------------------
// Adaptive concurrency gate (B2): when our own sockets run out, the number
// of probes in flight shrinks instead of the scan reporting false results.
// ---------------------------------------------------------------------------

type adaptiveGate struct {
	mu      sync.Mutex
	cond    *sync.Cond
	limit   int
	max     int
	inUse   int
	okCount int
	shrunk  bool
}

func newAdaptiveGate(max int) *adaptiveGate {
	if max < 1 {
		max = 1
	}
	g := &adaptiveGate{limit: max, max: max}
	g.cond = sync.NewCond(&g.mu)
	return g
}

func (g *adaptiveGate) acquire() {
	g.mu.Lock()
	for g.inUse >= g.limit {
		g.cond.Wait()
	}
	g.inUse++
	g.mu.Unlock()
}

func (g *adaptiveGate) release() {
	g.mu.Lock()
	g.inUse--
	g.cond.Signal()
	g.mu.Unlock()
}

// report tells the gate how the last probe went: a local error halves the
// limit (never below 4); many clean probes in a row slowly give it back.
func (g *adaptiveGate) report(localErr bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if localErr {
		g.okCount = 0
		nl := g.limit / 2
		if nl < 4 {
			nl = 4
		}
		if nl < g.limit {
			g.limit = nl
			g.shrunk = true
		}
		return
	}
	g.okCount++
	if g.limit < g.max && g.okCount >= 50 {
		g.okCount = 0
		g.limit++
		g.cond.Signal()
	}
}

func (g *adaptiveGate) currentLimit() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.limit
}

// isTimeoutErr is true for a net timeout error.
func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
