package main

// tui.go — Shâhrâh-e Âzâd terminal UI (v8).
//
// stdlib only. Raw terminal via ioctl TCGETS/TCSETS (Linux amd64+arm64).
// Everything layout-related is a pure function so it can be tested
// without a TTY. When raw mode is unavailable (non-TTY, pipe, unsupported
// OS, ioctl failure) runTUI returns false and the caller keeps the old
// numbered pick() menu — no behaviour regression.

import (
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"
)

// appVersion is kept as an alias for code outside tui.go.
const appVersion = brandVersion

// ---------------------------------------------------------------------------
// Branding
// ---------------------------------------------------------------------------

const (
	brandName     = "شاهراه آزاد"
	brandVersion  = "v8.0.0"
	brandTagline  = "اسکنر شبکه"
	brandChannel  = "https://t.me/ShahrahAzad"
	brandChannelT = "کانال: " + brandChannel
)

// ---------------------------------------------------------------------------
// Colors: tasteful, red ONLY for warnings
// ---------------------------------------------------------------------------

type palette struct{ on bool }

var (
	uiGreen  = "\x1b[1;32m"
	uiCyan   = "\x1b[1;36m"
	uiDim    = "\x1b[2m"
	uiBold   = "\x1b[1m"
	uiYellow = "\x1b[33m"
	uiRed    = "\x1b[1;31m"
	uiRev    = "\x1b[7m"
	uiReset  = "\x1b[0m"
)

// S wraps s in a style when the palette is on. Kept separate from
// paint() (which reads the package-level useColor) so tests can force off.
func (p palette) S(style, s string) string {
	if !p.on {
		return s
	}
	return style + s + uiReset
}

// uiColorOn mirrors useColor's rules but is checked at runTUI time, so
// NO_COLOR=1 and TERM=dumb always fall back to plain.
func uiColorOn() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	return isTerminalFile(os.Stdout)
}

// ---------------------------------------------------------------------------
// Raw terminal (termios). Linux amd64+arm64 only.
// ---------------------------------------------------------------------------

const (
	ioctlTCGETS = 0x5401
	ioctlTCSETS = 0x5402

	ioctlF_GETFL = 0x3 // F_GETFL (same value on amd64/arm64)
	ioctlF_SETFL = 0x4 // F_SETFL
	oNonblock    = 0x800

	termFlagICANON = 0x00000002
	termFlagECHO   = 0x00000008
	termFlagISIG   = 0x00000080
	termFlagIEXTEN = 0x00008000

	ccVTIME = 5 // offset within c_cc
	ccVMIN  = 6
)

// rawTermios is the kernel struct termios on linux/amd64 and linux/arm64:
// 4 x uint32 (Iflag/Oflag/Cflag/Lflag) = 16 bytes, then c_line (1 byte,
// kernel's unsigned char) at byte 16, then c_cc[] starting at byte 17.
// On amd64 c_cc is 19 bytes (NCCS=19); on arm64 it is 19. We reserve 32
// bytes of c_cc so the struct is a safe superset: TCGETS fills what the
// kernel knows, TCSETS reads only what the kernel knows. c_ispeed and
// c_ospeed follow (amd64 only, 4 bytes each) — they are preserved as read.
type rawTermios struct {
	Iflag  uint32
	Oflag  uint32
	Cflag  uint32
	Lflag  uint32
	Line   byte
	Cc     [32]byte
	Ispeed uint32
	Ospeed uint32
}

func ioctlTermios(fd uintptr, req uintptr, t *rawTermios) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(unsafe.Pointer(t)))
	if e != 0 {
		return e
	}
	return nil
}

// tcflushInput discards queued terminal input so keystrokes typed in
// the TUI are not echoed/consumed by the shell or a canonical prompt.
func tcflushInput(fd uintptr) {
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, 0x540B, 2) // TCFLSH, TCIOFLUSH
}

func fcntlGet(fd uintptr) (int, error) {
	r, _, e := syscall.Syscall(syscall.SYS_FCNTL, fd, ioctlF_GETFL, 0)
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}

func fcntlSet(fd uintptr, fl int) error {
	_, _, e := syscall.Syscall(syscall.SYS_FCNTL, fd, ioctlF_SETFL, uintptr(fl))
	if e != 0 {
		return e
	}
	return nil
}

// ttyState holds the saved termios and whether raw mode is active.
// The saved copy is the *original* canonical state; re-entering raw mode
// while active must not overwrite it (see enterRaw).
type ttyState struct {
	fd     uintptr
	saved  rawTermios
	active bool

	// Original fd status flags, saved the first time we set O_NONBLOCK.
	origFl  int
	flSaved bool
}

// rawSupported: linux and android (Termux) share the kernel termios
// ioctl interface. GOOS=android must NOT fall back to the numbered menu.
func rawSupported(goos, goarch string) bool {
	if goos != "linux" && goos != "android" {
		return false
	}
	return goarch == "amd64" || goarch == "arm64"
}

// enterRaw switches fd (usually os.Stdin) to non-canonical, no-echo,
// no-signal mode. If the state is already active, it simply re-applies
// raw mode without clobbering the saved original (savedOnce behavior).
func (st *ttyState) enterRaw() error {
	if st == nil {
		return fmt.Errorf("nil tty state")
	}
	if !rawSupported(runtime.GOOS, runtime.GOARCH) {
		return fmt.Errorf("raw terminal unsupported on %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	if !st.active {
		if err := ioctlTermios(st.fd, ioctlTCGETS, &st.saved); err != nil {
			return err
		}
	}
	raw := st.saved
	raw.Lflag &^= termFlagICANON | termFlagECHO | termFlagISIG | termFlagIEXTEN
	raw.Cc[ccVMIN] = 1
	raw.Cc[ccVTIME] = 0
	if err := ioctlTermios(st.fd, ioctlTCSETS, &raw); err != nil {
		return err
	}
	st.active = true
	return nil
}

// restore puts the terminal back to the saved original state.
// Safe to call more than once. Also restores the original fd flags
// if we saved them for non-blocking reads.
func (st *ttyState) restore() {
	if st == nil {
		return
	}
	if st.flSaved {
		_ = fcntlSet(st.fd, st.origFl)
		st.flSaved = false
	}
	if !st.active {
		return
	}
	_ = ioctlTermios(st.fd, ioctlTCSETS, &st.saved)
	st.active = false
}

// setNonblocking sets (or clears) O_NONBLOCK on the tty fd, saving the
// original flags once.
func (st *ttyState) setNonblocking(on bool) error {
	if st == nil {
		return nil
	}
	if on {
		if !st.flSaved {
			fl, err := fcntlGet(st.fd)
			if err != nil {
				return err
			}
			st.origFl = fl
			st.flSaved = true
		}
		fl, err := fcntlGet(st.fd)
		if err != nil {
			return err
		}
		if fl&oNonblock != 0 {
			return nil
		}
		return fcntlSet(st.fd, fl|oNonblock)
	}
	if st.flSaved {
		err := fcntlSet(st.fd, st.origFl)
		st.flSaved = false
		return err
	}
	return nil
}

// termSizeFrom reports (cols, rows) of fd, or (0,0) if unknown.
func termSizeFrom(fd uintptr) (int, int) {
	var ws struct{ Row, Col, X, Y uint16 }
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&ws)))
	if e != 0 || ws.Col == 0 {
		return 0, 0
	}
	return int(ws.Col), int(ws.Row)
}

// ---------------------------------------------------------------------------
// Key decoding (pure)
// ---------------------------------------------------------------------------

type keyKind int

const (
	keyNone keyKind = iota
	keyUp
	keyDown
	keyLeft
	keyRight
	keyEnter
	keyEsc
	keyBackspace
	keyCtrlC
	keyRune
)

type key struct {
	kind keyKind
	r    rune
}

// decodeKeys turns a raw byte buffer into key events. It understands
// UTF-8, \r \n \x7f, Ctrl+C, and the CSI arrow sequences "\x1b[A" etc.
// Anything unrecognised is dropped (keyNone) rather than misread.
// Multi-byte UTF-8 (Persian digits etc.) must be complete in buf.
func decodeKeys(buf []byte) []key {
	var out []key
	for i := 0; i < len(buf); {
		k, n, needMore := decodeOne(buf[i:])
		if needMore {
			// incomplete at the tail: stop; caller (pump) will wait
			break
		}
		if n <= 0 {
			break
		}
		if k.kind != keyNone {
			out = append(out, k)
		}
		i += n
	}
	return out
}

// isDigitRune: 1..9 (Latin or Persian), used for number shortcuts.
func isDigitRune(r rune) (int, bool) {
	switch {
	case r >= '0' && r <= '9':
		return int(r - '0'), true
	case r >= '۰' && r <= '۹':
		return int(r - '۰'), true
	case r >= '٠' && r <= '٩':
		return int(r - '٠'), true
	}
	return 0, false
}

// ---------------------------------------------------------------------------
// Pure layout helpers
// ---------------------------------------------------------------------------

// bar draws a [####----] progress bar of a fixed inner width.
func bar(pct, width int) string {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	if width < 4 {
		width = 4
	}
	filled := pct * width / 100
	return "[" + strings.Repeat("#", filled) + strings.Repeat("-", width-filled) + "]"
}

// hr returns a horizontal rule of n columns.
func hr(n int) string {
	if n < 1 {
		n = 1
	}
	return strings.Repeat("─", n)
}

// clip is ANSI-aware: it copies escape sequences (CSI SGR etc.) verbatim
// without counting them toward the visible width, and cuts only visible
// runes. When truncation happens an ellipsis is appended (the escape
// sequences before it are preserved, and a trailing reset is NOT added —
// callers that care can wrap the whole line).
func clip(s string, w int) string {
	if w <= 0 {
		return ""
	}
	// Count visible runes first (ANSI escapes are zero-width).
	visTotal := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			i = ansiSeqEnd(s, i)
			continue
		}
		_, sz := utf8.DecodeRuneInString(s[i:])
		visTotal++
		i += sz
	}
	if visTotal <= w {
		return s
	}
	if w == 1 {
		return "…"
	}
	var b strings.Builder
	vis := 0
	for i := 0; i < len(s) && vis < w-1; {
		if s[i] == 0x1b {
			j := ansiSeqEnd(s, i)
			b.WriteString(s[i:j])
			i = j
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		b.WriteRune(r)
		vis++
		i += sz
	}
	b.WriteString("…")
	if strings.Contains(s, "\x1b[") {
		b.WriteString(uiReset)
	}
	return b.String()
}

// ansiSeqEnd returns the index just past the escape sequence at s[i].
func ansiSeqEnd(s string, i int) int {
	j := i + 1
	if j < len(s) && s[j] == '[' {
		j++
		for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
			j++
		}
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
			j++
		}
		if j < len(s) {
			j++
		}
		return j
	}
	if j < len(s) {
		return j + 1
	}
	return j
}

// clipPlain clips a plain (uncoloured) string to at most w runes.
func clipPlain(s string, w int) string {
	if w <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= w {
		return s
	}
	if w == 1 {
		return "…"
	}
	return string(r[:w-1]) + "…"
}

// rlPad right-pads s to w runes (no truncation).
func rlPad(s string, w int) string {
	n := len([]rune(s))
	if n >= w {
		return s
	}
	return s + strings.Repeat(" ", w-n)
}

// ---------------------------------------------------------------------------
// Screen model
// ---------------------------------------------------------------------------

type screenID int

const (
	scrHome screenID = iota
	scrScan
	scrResults
)

// homeItem is one row of the home menu.
type homeItem struct {
	num   rune // '1'..'4', '0'
	label string
	note  string
	edge  string // highlighted colour style ("" = none)
	hot   bool   // the ONE primary action
}

// homeItems is the single source of truth for the home menu.
func homeItems() []homeItem {
	return []homeItem{
		{num: '1', label: "تست IP (TCP)", note: "رنج ایران یا CIDR دلخواه"},
		{num: '2', label: "تست DNS ریزالورها", note: "سلامت و فیلترینگ"},
		{num: '3', label: "اسکن SNI", note: "نفوذ با نام دامنه"},
		{num: '0', label: "خروج", note: "بستن برنامه"},
	}
}

// onlineState is a cheap, bounded probe result.
type onlineState struct {
	up      bool
	checked bool
	via     string
	rttMs   int64
}

func (o onlineState) text() string {
	if !o.checked {
		return "در حال بررسی اتصال…"
	}
	if o.up {
		return fmt.Sprintf("آنلاین — %s (%dms)", o.via, o.rttMs)
	}
	return "آفلاین — اتصال اینترنت پیدا نشد"
}

// probeOnline probes three well-known endpoints concurrently; first
// success wins, overall bounded by timeout.
func probeOnline(timeout time.Duration) onlineState {
	targets := []string{"1.1.1.1:443", "8.8.8.8:53", "9.9.9.9:443"}
	start := time.Now()
	type res struct {
		via string
		ok  bool
	}
	ch := make(chan res, len(targets))
	for _, t := range targets {
		t := t
		go func() {
			c, err := net.DialTimeout("tcp", t, timeout)
			if err == nil {
				c.Close()
				ch <- res{via: t, ok: true}
				return
			}
			ch <- res{ok: false}
		}()
	}
	deadline := time.After(timeout)
	for i := 0; i < len(targets); i++ {
		select {
		case r := <-ch:
			if r.ok {
				return onlineState{up: true, checked: true, via: r.via, rttMs: time.Since(start).Milliseconds()}
			}
		case <-deadline:
			return onlineState{up: false, checked: true}
		}
	}
	return onlineState{up: false, checked: true}
}

// homeModel is the state of the home screen.
type homeModel struct {
	cursor int
	online onlineState
}

// move changes the cursor by delta, wrapping.
func (h *homeModel) move(delta, n int) {
	if n <= 0 {
		return
	}
	h.cursor = (h.cursor + delta + n) % n
}

// renderHome builds the home screen as logical lines.
func renderHome(h homeModel, width, height int, p palette) []string {
	if width < 24 {
		width = 24
	}
	items := homeItems()
	var L []string

	L = append(L, "")
	title := fa(brandName)
	L = append(L, p.S(uiBold+uiCyan, "  "+clipPlain(title, width-4)))
	L = append(L, p.S(uiDim, "  "+clipPlain(fa(brandTagline)+"  ·  "+brandVersion, width-4)))
	L = append(L, p.S(uiDim, "  "+hr(width-4)))

	// status line
	stTxt := fa(h.online.text())
	stStyle := uiDim
	if h.online.checked {
		if h.online.up {
			stStyle = uiGreen
		} else {
			stStyle = uiYellow // never red for a status readout
		}
	}
	L = append(L, "")
	L = append(L, "  "+p.S(stStyle, clipPlain(stTxt, width-4)))
	L = append(L, "")

	// menu
	for i, it := range items {
		sel := i == h.cursor
		bullet := "  "
		num := string(it.num) + ")"
		switch {
		case sel && it.hot:
			bullet = p.S(uiGreen, "▸ ")
		case sel:
			bullet = p.S(uiCyan, "▸ ")
		}
		line := bullet + p.S(uiBold, num) + " "
		labelStyle := ""
		if sel {
			labelStyle = uiRev
		}
		if it.hot && !sel {
			labelStyle = uiBold
		}
		label := fa(it.label)
		if labelStyle != "" {
			label = p.S(labelStyle, label)
		}
		line += label
		if it.note != "" && width >= 56 {
			line += p.S(uiDim, "  —  "+fa(it.note))
		}
		L = append(L, clip(line, width))
	}

	L = append(L, "")
	L = append(L, "  "+p.S(uiYellow, clipPlain(fa("فقط رنج مجاز را اسکن کن."), width-4)))
	L = append(L, p.S(uiDim, clipPlain(fa("↑↓ حرکت · Enter انتخاب · عدد مستقیم · q/Esc خروج"), width-4)))
	L = append(L, p.S(uiDim, "  "+hr(width-4)))
	// One copy-ready plain URL line: label + URL on the same line.
	L = append(L, p.S(uiDim, fa("کانال")+": ")+p.S(uiCyan, brandChannel))

	// pad to height
	for len(L) < height {
		L = append(L, "")
	}
	return L
}

// ---------------------------------------------------------------------------
// Live scan screen
// ---------------------------------------------------------------------------

const (
	maxLiveFinds = 6
	maxLiveWarn  = 2
)

// scanSnap is a copy of liveStats fields, taken with atomics so the UI
// goroutine never races the collector.
type scanSnap struct {
	Total     int64
	Done      int64
	Open      int64
	LocalErr  int64
	Speed     float64
	Pct       float64
	ETA       string
	SuccAll   float64
	SuccRec   float64
	Elapsed   string
	DownWarn  bool
	Rewinding bool
}

// scanModel is the live-scan screen state.
type scanModel struct {
	Title    string
	Total    int
	Paused   bool
	Stopping bool
	Snap     scanSnap
	Finds    []string // newest first, pre-formatted IP:port
	Warns    []string // newest first, warning lines
	Age      time.Duration
}

// addFind prepends a find, capped.
func (s *scanModel) addFind(f string) {
	s.Finds = append([]string{f}, s.Finds...)
	if len(s.Finds) > maxLiveFinds {
		s.Finds = s.Finds[:maxLiveFinds]
	}
}

// addWarn prepends a warning, capped.
func (s *scanModel) addWarn(w string) {
	s.Warns = append([]string{w}, s.Warns...)
	if len(s.Warns) > maxLiveWarn {
		s.Warns = s.Warns[:maxLiveWarn]
	}
}

// etaText formats seconds remaining.
func etaText(speed float64, total, done int64) string {
	if speed <= 0 || total <= done {
		return "—"
	}
	secs := int(float64(total-done) / speed)
	if secs < 1 {
		return "کمتر از ۱ ثانیه"
	}
	if secs > 3600 {
		h := secs / 3600
		m := (secs % 3600) / 60
		return fmt.Sprintf("%d ساعت و %d دقیقه", h, m)
	}
	if secs > 60 {
		return fmt.Sprintf("%d دقیقه و %d ثانیه", secs/60, secs%60)
	}
	return fmt.Sprintf("%d ثانیه", secs)
}

// renderScan builds the live-scan screen. width/height in columns/rows.
func renderScan(s scanModel, width, height int, p palette) []string {
	if width < 28 {
		width = 28
	}
	var L []string
	L = append(L, "")
	L = append(L, p.S(uiCyan+uiBold, "  "+clipPlain(fa(s.Title), width-4)))
	L = append(L, p.S(uiDim, "  "+hr(width-4)))
	L = append(L, "")

	// progress bar + pct
	pct := int(s.Snap.Pct + 0.5)
	barW := width - 22
	if barW < 10 {
		barW = 10
	}
	if barW > 40 {
		barW = 40
	}
	line := "  " + p.S(uiGreen, bar(pct, barW)) + " " +
		p.S(uiBold, toPersianDigits(strconv.Itoa(pct))+"٪")
	L = append(L, clip(line, width))

	// counts
	d := func(n int64) string { return fnum(n) }
	L = append(L, clip("  "+
		p.S(uiDim, fa("بررسی‌شده"))+": "+p.S(uiBold, d(s.Snap.Done)+"/"+d(s.Snap.Total))+
		"   "+p.S(uiGreen, fa("باز"))+": "+p.S(uiBold, d(s.Snap.Open))+
		"   "+p.S(uiDim, fa("بسته"))+": "+d(maxI64(0, s.Snap.Done-s.Snap.Open-s.Snap.LocalErr)), width))
	if s.Snap.LocalErr > 0 {
		L = append(L, clip("  "+p.S(uiYellow, fa("خطای محلی"))+": "+d(s.Snap.LocalErr), width))
	}

	// speed / ETA / elapsed
	L = append(L, clip("  "+
		p.S(uiDim, fa("سرعت"))+": "+p.S(uiBold, toPersianDigits(fmt.Sprintf("%.0f", s.Snap.Speed))+" در ثانیه")+
		"   "+p.S(uiDim, fa("مانده"))+": "+toPersianDigits(s.Snap.ETA), width))
	L = append(L, clip("  "+
		p.S(uiDim, fa("گذشته"))+": "+toPersianDigits(s.Snap.Elapsed)+
		"   "+p.S(uiDim, fa("موفقیت"))+": "+toPersianDigits(fmt.Sprintf("%.1f", s.Snap.SuccAll))+"٪", width))

	L = append(L, "")

	// warnings (red is used ONLY here)
	if s.Snap.DownWarn {
		L = append(L, "  "+p.S(uiRed, clipPlain(fa("هشدار: اتصال خودت قطع به‌نظر می‌رسد"), width-4)))
	}
	for _, w := range s.Warns {
		L = append(L, "  "+p.S(uiYellow, clipPlain(w, width-4)))
	}

	// latest finds
	L = append(L, p.S(uiDim, "  "+hr(width-4)))
	if len(s.Finds) == 0 {
		L = append(L, "  "+p.S(uiDim, fa("هنوز نتیجه‌ای پیدا نشده…")))
	} else {
		L = append(L, "  "+p.S(uiGreen, fa("آخرین‌ها:")))
		for i, f := range s.Finds {
			if i >= height-12 {
				break
			}
			L = append(L, clip("   "+p.S(uiGreen, "●")+" "+f, width))
		}
	}

	// footer hint
	hint := fa("p توقف/ادامه  ·  s یا Esc  توقف اسکن  ·  Ctrl+C  توقف")
	if s.Paused {
		hint = fa("متوقف شده — p برای ادامه")
	}
	if s.Stopping {
		hint = fa("در حال توقف…")
	}
	for len(L) < height-2 {
		L = append(L, "")
	}
	L = append(L, p.S(uiDim, "  "+hr(width-4)))
	L = append(L, "  "+p.S(uiDim, clipPlain(hint, width-4)))
	return L
}

func maxI64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// ---------------------------------------------------------------------------
// Results screen
// ---------------------------------------------------------------------------

// resultRow is one copy-ready line of the ranked list.
type resultRow struct {
	Addr    string // IP:port — LTR
	Latency int64
	Detail  string
}

// resultsModel is the results-screen state.
type resultsModel struct {
	Title    string
	Rows     []resultRow
	Scroll   int
	Total    int
	Open     int
	Saved    []string // saved file paths
	Err      string   // warning shown in red
	Interr   bool     // scan was interrupted
	NoColorP bool
	Notice   string // transient info line (e.g. "کپی شد")
}

// renderResults builds the results screen. `portable` toggles the copy
// style: plain addresses on one column when true.
func renderResults(rs resultsModel, width, height int, p palette) []string {
	if width < 28 {
		width = 28
	}
	var L []string
	L = append(L, "")
	L = append(L, p.S(uiCyan+uiBold, "  "+clipPlain(fa(rs.Title), width-4)))
	L = append(L, p.S(uiDim, "  "+hr(width-4)))
	L = append(L, "")

	if rs.Interr {
		L = append(L, "  "+p.S(uiYellow, clipPlain(fa("اسکن نیمه‌کاره قطع شده؛ نتیجه ناقص است."), width-4)))
	}
	if rs.Err != "" {
		L = append(L, "  "+p.S(uiRed, clipPlain(fa(rs.Err), width-4)))
	}

	L = append(L, clip("  "+
		p.S(uiDim, fa("بررسی‌شده"))+": "+p.S(uiBold, fnum(int64(rs.Total)))+
		"   "+p.S(uiGreen, fa("باز"))+": "+p.S(uiBold, fnum(int64(rs.Open))), width))
	L = append(L, "")

	if len(rs.Rows) == 0 {
		L = append(L, "  "+p.S(uiYellow, clipPlain(fa("هیچ نتیجه‌ای پیدا نشد."), width-4)))
		L = append(L, "  "+p.S(uiDim, clipPlain(fa("رنج یا زمان را بازتر کن."), width-4)))
	} else {
		L = append(L, "  "+p.S(uiGreen, fa("لیست آماده‌ی کپی:")))
		L = append(L, p.S(uiDim, "  "+hr(width-4)))
		// visible window (scroll clamped)
		start := rs.Scroll
		if start < 0 {
			start = 0
		}
		if start > len(rs.Rows) {
			start = len(rs.Rows)
		}
		avail := height - len(L) - 6
		if avail < 3 {
			avail = 3
		}
		end := start + avail
		if end > len(rs.Rows) {
			end = len(rs.Rows)
		}
		for i := start; i < end; i++ {
			r := rs.Rows[i]
			num := p.S(uiDim, fmt.Sprintf("%2d.", i+1))
			addr := r.Addr // keep LTR
			if width >= 48 && r.Detail != "" {
				L = append(L, clip("  "+num+" "+p.S(uiBold, addr)+p.S(uiDim, "  "+r.Detail), width))
			} else {
				L = append(L, clip("  "+num+" "+p.S(uiBold, addr), width))
			}
		}
		if len(rs.Rows) > avail {
			L = append(L, p.S(uiDim, fmt.Sprintf("  [%d-%d از %d]", start+1, end, len(rs.Rows))))
		}
	}

	L = append(L, "")
	if len(rs.Saved) > 0 {
		L = append(L, "  "+p.S(uiDim, fa("ذخیره شد:")))
		for _, f := range rs.Saved {
			L = append(L, "  "+p.S(uiCyan, clipPlain(f, width-4)))
		}
	}

	for len(L) < height-3 {
		L = append(L, "")
	}
	L = append(L, p.S(uiDim, "  "+hr(width-4)))
	hint := fa("↑↓ پیمایش · c کپی مسیر · Enter/Esc/q بازگشت")
	if rs.Notice != "" {
		hint = fa(rs.Notice)
	}
	L = append(L, "  "+p.S(uiDim, clipPlain(hint, width-4)))
	// One copy-ready plain URL line: label + URL on the same line.
	L = append(L, p.S(uiDim, fa("کانال")+": ")+p.S(uiCyan, brandChannel))
	return L
}

// ---------------------------------------------------------------------------
// Terminal writer: raw full-screen drawing without extra dependencies
// ---------------------------------------------------------------------------

type uiScreen struct {
	w, h int
	p    palette
	out  *os.File
	last string // last frame drawn (dedupe redraws)
}

// clear erases the screen and homes the cursor. It MUST reset the
// dedupe cache: after any external write (submenu output, finish dump)
// an unchanged logical frame would otherwise never be redrawn.
func (u *uiScreen) clear() {
	u.last = ""
	fmt.Fprint(u.out, "\x1b[2J\x1b[H")
}

// invalidate forces the next draw to repaint even if the frame is
// logically unchanged (after direct stdout writes outside draw()).
func (u *uiScreen) invalidate() { u.last = "" }

// draw writes the frame: clear, then each line on its own row.
// Each line is clipped to the screen width (ANSI-aware).
func (u *uiScreen) draw(lines []string) {
	frame := strings.Join(lines, "\n")
	if frame == u.last {
		return // unchanged: no flicker, no spam
	}
	u.last = frame
	var b strings.Builder
	b.WriteString("\x1b[H")
	for y, l := range lines {
		if y >= u.h {
			break
		}
		if y > 0 {
			b.WriteString("\r\n")
		}
		b.WriteString("\x1b[K")
		b.WriteString(clip(l, u.w))
	}
	b.WriteString("\x1b[J")
	fmt.Fprint(u.out, b.String())
}

// refreshSize re-reads the terminal size; returns true if it changed.
func (u *uiScreen) refreshSize(fd uintptr) bool {
	w, h := termSizeFrom(fd)
	if w <= 0 || h <= 0 {
		return false
	}
	if w == u.w && h == u.h {
		return false
	}
	u.w, u.h = w, h
	return true
}

// ---------------------------------------------------------------------------
// Key pump: ONE dedicated reader goroutine, never stacked.
//
// The pump runs for the WHOLE TUI session (created in runTUI, passed to
// sub-screens). Bytes are pulled from a NON-BLOCKING fd with a poll loop,
// so the pump can be disabled while a canonical-mode bufio prompt owns
// stdin. Key state is preserved across disable/enable in the pump's
// `pending` queue so no key is lost and none is stolen.
// ---------------------------------------------------------------------------

// keyPump is the single stdin reader. Use startKeyPump to build it.
type keyPump struct {
	keys     chan key
	enable   chan struct{} // buffered(1): request enabled = true
	disable  chan struct{} // buffered(1): request enabled = false
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once

	// leftCh carries a stopped-yet-undelivered key back out? Not needed:
	// `keys` is never closed until stop; receivers already drain it.
}

// startKeyPump starts the pump goroutine. fd is set non-blocking by the
// pump (caller must restore flags on exit, e.g. via ttyState.restore).
// The returned pump starts ENABLED. Call stop() when the TUI exits.
func startKeyPump(fd uintptr) *keyPump {
	p := &keyPump{
		keys:    make(chan key, 32),
		enable:  make(chan struct{}, 1),
		disable: make(chan struct{}, 1),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	// Pipe the commands into the loop via select inside the goroutine.
	go p.run(fd)
	return p
}

// setEnabled toggles whether the pump consumes bytes from fd. While
// disabled, bytes stay in the kernel buffer (poll returns POLLIN but we
// simply don't read) — canonical-mode bufio readers then own stdin.
// Any key already decoded is delivered before reading again.
func (p *keyPump) setEnabled(on bool) {
	if p == nil {
		return
	}
	if on {
		select {
		case p.enable <- struct{}{}:
		default:
		}
		// drain a pending disable so ordering is deterministic
		select {
		case <-p.disable:
		default:
		}
	} else {
		select {
		case p.disable <- struct{}{}:
		default:
		}
		select {
		case <-p.enable:
		default:
		}
	}
}

// stop terminates the pump; the keys channel is closed afterwards.
func (p *keyPump) stopPump() {
	if p == nil {
		return
	}
	p.stopOnce.Do(func() { close(p.stop) })
}

// wait blocks until the pump goroutine has exited and restored fd flags.
func (p *keyPump) wait() {
	if p == nil {
		return
	}
	<-p.done
}

// KeyCh is the receive side for all UI loops.
func (p *keyPump) ch() <-chan key { return p.keys }

// run is the pump loop. It:
//   - stays blocked on a short poll interval (5ms) so stop/disable are
//     observed quickly;
//   - only calls Read when enabled AND poll reported readable;
//   - flushes a lone ESC after a 40ms grace window (ESC_GRACE) if no
//     following byte arrived — arrows arriving within the grace still
//     decode as one CSI sequence;
//   - preserves partial UTF-8 / incomplete CSI across reads;
//   - never steals bytes while disabled (they remain in the kernel tty).
func (p *keyPump) run(fd uintptr) {
	defer close(p.done)
	defer close(p.keys)

	// Non-blocking so poll() is the only blocking call. Original flags
	// are restored on exit: the fd is shared with the shell, and a
	// leaked O_NONBLOCK garbles the shell after the program ends.
	if fl, err := fcntlGet(fd); err == nil {
		defer func() { _ = fcntlSet(fd, fl) }()
		_ = fcntlSet(fd, fl|oNonblock)
	}

	enabled := true // starts enabled
	var buf []byte
	var tmp [64]byte

	const escGrace = 40 * time.Millisecond
	var escPendingAt time.Time // when we first saw a lone ESC

	pollfd := []pollFd{{fd: int32(fd), events: pollIn}}

	flushBuf := func() bool {
		for len(buf) > 0 {
			k, n, needMore := decodeOne(buf)
			if needMore {
				// Special-case: a lone ESC at the front has waited > grace.
				if buf[0] == 0x1b && len(buf) == 1 && !escPendingAt.IsZero() &&
					time.Since(escPendingAt) >= escGrace {
					buf = buf[1:]
					escPendingAt = time.Time{}
					select {
					case p.keys <- key{kind: keyEsc}:
					case <-p.stop:
						return false
					}
					continue
				}
				break
			}
			buf = buf[n:]
			if buf == nil {
				// reset ESC tracking once buffer drained
				escPendingAt = time.Time{}
			}
			if k.kind == keyNone {
				continue
			}
			select {
			case p.keys <- k:
			case <-p.stop:
				return false
			}
		}
		// If buffer now begins with a lone ESC, remember the time so we
		// can flush it after the grace window.
		if len(buf) == 1 && buf[0] == 0x1b && escPendingAt.IsZero() {
			escPendingAt = time.Now()
		}
		if len(buf) > 0 && buf[0] != 0x1b {
			// Only track ESC grace; other partials wait forever (valid).
			escPendingAt = time.Time{}
		}
		return true
	}

	for {
		// Handle control commands without blocking.
		select {
		case <-p.stop:
			return
		case <-p.enable:
			enabled = true
		case <-p.disable:
			enabled = false
		default:
		}

		// If we have a complete key ready, deliver it before polling.
		if enabled && len(buf) > 0 {
			if !flushBuf() {
				return
			}
		}

		// Timeout: shorter when we are waiting to flush a lone ESC.
		timeoutMs := 20
		if enabled && len(buf) == 1 && buf[0] == 0x1b && !escPendingAt.IsZero() {
			rem := escGrace - time.Since(escPendingAt)
			if rem <= 0 {
				// Escape grace expired: deliver ESC.
				buf = buf[1:]
				escPendingAt = time.Time{}
				select {
				case p.keys <- key{kind: keyEsc}:
				case <-p.stop:
					return
				}
				continue
			}
			tm := int(rem / time.Millisecond)
			if tm < 1 {
				tm = 1
			}
			timeoutMs = tm
		}

		if !enabled {
			// Do not read stdin; just wait for control.
			select {
			case <-p.stop:
				return
			case <-p.enable:
				enabled = true
			case <-p.disable:
				enabled = false
			case <-time.After(20 * time.Millisecond):
			}
			continue
		}

		// Poll the fd.
		n, err := sysPoll(pollfd, timeoutMs)
		if err != nil && err != syscall.EINTR {
			// Unexpected poll failure: back off briefly, keep going.
			select {
			case <-p.stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			continue
		}
		if n <= 0 || pollfd[0].revents&(pollIn|pollHup|pollErr) == 0 {
			// Timeout: check ESC grace again on next loop.
			if len(buf) == 1 && buf[0] == 0x1b && !escPendingAt.IsZero() &&
				time.Since(escPendingAt) >= escGrace {
				buf = buf[1:]
				escPendingAt = time.Time{}
				select {
				case p.keys <- key{kind: keyEsc}:
				case <-p.stop:
					return
				}
			}
			continue
		}

		// Readable. Read as much as available.
		rn, rerr := syscall.Read(int(fd), tmp[:])
		if rn > 0 {
			buf = append(buf, tmp[:rn]...)
			// If we had a pending ESC and got more bytes, it is part of a
			// sequence (or ESC followed by another key) - clear the timer;
			// flushBuf will decode.
			escPendingAt = time.Time{}
			if !flushBuf() {
				return
			}
			continue
		}
		if rerr == syscall.EINTR {
			continue
		}
		if rerr == syscall.EAGAIN || rerr == syscall.EWOULDBLOCK || rn == 0 {
			// Spurious wakeup; retry after tiny backoff.
			select {
			case <-p.stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			continue
		}
		// Hard error (fd closed/EIO): wait for stop.
		select {
		case <-p.stop:
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// ---------------------------------------------------------------------------
// Minimal poll(2) wrapper (stdlib syscall has no portable poll on Linux
// for our supported arches — implement with SYS_PPOLL or poll(2)).
// On linux/amd64 & arm64 SYS_POLL exists (amd64: 7, arm64: not present;
// arm64 uses ppoll syscall 73). Use SYS_PPOLL everywhere: amd64 needs
// timespec pointer. We use SYS_PPOLL with a timespec; works on both.
// ---------------------------------------------------------------------------

const (
	pollIn  = 0x0001 // POLLIN
	pollErr = 0x0008 // POLLERR
	pollHup = 0x0010 // POLLHUP
)

type pollFd struct {
	fd      int32
	events  int16
	revents int16
}

type timespec struct {
	Sec  int64
	Nsec int64
}

// sysPoll invokes ppoll(2) via SYS_PPOLL with a timeout in milliseconds.
// Returns number of ready fds (0 on timeout).
func sysPoll(fds []pollFd, timeoutMs int) (int, error) {
	var ts *timespec
	if timeoutMs >= 0 {
		ts = &timespec{
			Sec:  int64(timeoutMs / 1000),
			Nsec: int64(timeoutMs%1000) * 1e6,
		}
	}
	nfd := uintptr(len(fds))
	var fdptr uintptr
	if len(fds) > 0 {
		fdptr = uintptr(unsafe.Pointer(&fds[0]))
	}
	var tsptr uintptr
	if ts != nil {
		tsptr = uintptr(unsafe.Pointer(ts))
	}
	r1, _, e := syscall.Syscall6(syscall.SYS_PPOLL, fdptr, nfd, tsptr, 0, 0, 0)
	if e != 0 {
		return -1, e
	}
	return int(r1), nil
}

// decodeOne decodes one key from the front of buf.
// needMore=true means buf holds an incomplete sequence (ESC alone,
// partial CSI, or partial UTF-8) and the caller should read more.
// The pump handles the ESC grace timeout separately.
func decodeOne(buf []byte) (k key, consumed int, needMore bool) {
	if len(buf) == 0 {
		return key{kind: keyNone}, 0, true
	}
	b := buf[0]
	if b == 0x1b {
		if len(buf) == 1 {
			// Could be ESC alone or start of sequence. The pump waits a
			// grace window (see escGrace) before flushing as bare ESC.
			return key{kind: keyNone}, 0, true
		}
		if buf[1] == '[' {
			// CSI: params 0x30-0x3f, intermediates 0x20-0x2f, final 0x40-0x7e
			i := 2
			for i < len(buf) && buf[i] >= 0x30 && buf[i] <= 0x3f {
				i++
			}
			for i < len(buf) && buf[i] >= 0x20 && buf[i] <= 0x2f {
				i++
			}
			if i >= len(buf) {
				return key{kind: keyNone}, 0, true
			}
			final := buf[i]
			i++
			switch final {
			case 'A':
				return key{kind: keyUp}, i, false
			case 'B':
				return key{kind: keyDown}, i, false
			case 'C':
				return key{kind: keyRight}, i, false
			case 'D':
				return key{kind: keyLeft}, i, false
			default:
				return key{kind: keyNone}, i, false
			}
		}
		// ESC followed by something else: treat ESC as a key, leave rest.
		return key{kind: keyEsc}, 1, false
	}
	// Non-ESC: try to decode a full rune.
	if b < 0x80 {
		switch {
		case b == '\r' || b == '\n':
			return key{kind: keyEnter}, 1, false
		case b == 0x7f || b == 0x08:
			return key{kind: keyBackspace}, 1, false
		case b == 0x03:
			return key{kind: keyCtrlC}, 1, false
		case b < 0x20:
			return key{kind: keyNone}, 1, false
		default:
			return key{kind: keyRune, r: rune(b)}, 1, false
		}
	}
	// multi-byte UTF-8
	if !utf8.FullRune(buf) {
		return key{kind: keyNone}, 0, true
	}
	r, sz := utf8.DecodeRune(buf)
	if r == utf8.RuneError && sz == 1 {
		return key{kind: keyNone}, 1, false
	}
	return key{kind: keyRune, r: r}, sz, false
}

// waitKey reads one key from ch, or keyNone on timeout (<=0 = block).
func waitKey(ch <-chan key, timeout time.Duration) key {
	if timeout <= 0 {
		k, ok := <-ch
		if !ok {
			return key{kind: keyNone}
		}
		return k
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case k, ok := <-ch:
		if !ok {
			return key{kind: keyNone}
		}
		return k
	case <-t.C:
		return key{kind: keyNone}
	}
}

// drainPending removes (and discards) currently queued keys. Called
// after re-enabling the pump following a canonical sub-menu, so stale
// keystrokes typed at the prompt don't leak into the TUI. It NEVER
// touches stdin itself — only the decoded queue.
func drainPending(ch <-chan key) {
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		default:
			return
		}
	}
}

// ---------------------------------------------------------------------------
// engine hooks (installed only during a TUI scan)
// ---------------------------------------------------------------------------

var (
	uiProgress func(st *liveStats) // engine: called periodically during a scan
	uiFind     func(Result)        // engine: called from collector for each open result
	uiWarn     func(string)        // engine: called from collector for warnings (optional)
	uiPaused   func() bool         // engine: true => workers pause between jobs
	uiStop     func() bool         // engine: true => feeder stops and workers abort
)

// liveStatsPtr is captured by uiProgress so the UI can poll the stats
// pointer at its own cadence instead of relying on engine tick frequency.
// NOTE on atomic.Value semantics: it stores *liveStats. The first Store
// (in uiProgress during a scan) sets the type to *liveStats. Storing a
// typed nil *liveStats is legal because the dynamic type is unchanged.
// A Load before any Store returns a nil interface{}; the two-
// value type assertion `st, ok := v.(*liveStats)` yields ok=false, so we
// always use the comma-ok form and treat st==nil as "no stats yet".
var liveStatsPtr atomic.Value // holds *liveStats

// ---------------------------------------------------------------------------
// UI state shared with the engine hooks
// ---------------------------------------------------------------------------

type uiState struct {
	mu       sync.Mutex
	model    scanModel
	paused   int32
	stopping int32
	findsCh  chan string
	warnCh   chan string
}

var gUI uiState

// drainHooks moves pending engine events into the model under lock.
func drainHooks() {
	gUI.mu.Lock()
	defer gUI.mu.Unlock()
	for {
		select {
		case f := <-gUI.findsCh:
			gUI.model.addFind(f)
		default:
			goto warn
		}
	}
warn:
	for {
		select {
		case w := <-gUI.warnCh:
			gUI.model.addWarn(w)
		default:
			return
		}
	}
}

// installHooks wires the global engine hooks to the UI. findCh/warnCh
// must be non-nil channels (buffered, non-blocking writes on the engine).
func installHooks(findCh, warnCh chan string) {
	gUI.findsCh = findCh
	gUI.warnCh = warnCh
	uiProgress = func(st *liveStats) {
		liveStatsPtr.Store(st)
	}
	uiFind = func(r Result) {
		line := fmt.Sprintf("%s:%d  %dms", r.IP, r.Port, r.LatencyMs)
		if findCh != nil {
			select {
			case findCh <- line:
			default:
			}
		}
	}
	uiWarn = func(w string) {
		if warnCh != nil {
			select {
			case warnCh <- w:
			default:
			}
		}
	}
	uiPaused = func() bool { return atomic.LoadInt32(&gUI.paused) != 0 }
	uiStop = func() bool { return atomic.LoadInt32(&gUI.stopping) != 0 }
}

func uninstallHooks() {
	uiProgress = nil
	uiFind = nil
	uiWarn = nil
	uiPaused = nil
	uiStop = nil
	liveStatsPtr.Store((*liveStats)(nil))
	atomic.StoreInt32(&gUI.paused, 0)
	atomic.StoreInt32(&gUI.stopping, 0)
}

// snapshotStats copies the atomics of liveStats into a plain struct.
// Only atomics + immutable fields are read, so it is race-safe against
// the collector. (Engine diff: liveStats must expose everOpen as atomic;
// networkDownSuspected() must read only atomics.)
func snapshotStats(st *liveStats) scanSnap {
	if st == nil {
		return scanSnap{}
	}
	done := st.done.Load()
	total := st.total
	open := st.open.Load()
	le := st.localErr.Load()
	elapsed := time.Since(st.start).Seconds()
	speed := 0.0
	if elapsed > 0 {
		speed = float64(done) / elapsed
	}
	pct := 0.0
	if total > 0 {
		pct = 100 * float64(done) / float64(total)
	}
	succAll := 0.0
	if done > 0 {
		succAll = 100 * float64(open) / float64(done)
	}
	succRec := 0.0
	if n := st.recentN.Load(); n > 0 {
		succRec = 100 * float64(st.recentOK.Load()) / float64(n)
	}
	return scanSnap{
		Total:    total,
		Done:     done,
		Open:     open,
		LocalErr: le,
		Speed:    speed,
		Pct:      pct,
		ETA:      etaText(speed, total, done),
		SuccAll:  succAll,
		SuccRec:  succRec,
		Elapsed:  formatFullScanDuration(time.Duration(elapsed) * time.Second),
		DownWarn: st.networkDownSuspected(),
	}
}

// ---------------------------------------------------------------------------
// runTUI: the entry point
// ---------------------------------------------------------------------------

// runTUI runs the full-screen UI. Returns true if the user exited through
// the TUI, false if raw mode could not be entered (caller keeps pick()).
func runTUI(m *menuState) bool {
	tty := &ttyState{fd: os.Stdin.Fd()}
	if err := tty.enterRaw(); err != nil {
		return false
	}
	w, h := termSizeFrom(os.Stdout.Fd())
	if w <= 0 || h <= 0 {
		w, h = 80, 24
	}
	// Minimum sane area: below this the numbered menu is better.
	// Checked BEFORE entering the alternate screen so a false return
	// never touches the user's screen.
	if w < 24 || h < 8 {
		tty.restore()
		return false
	}

	screen := &uiScreen{w: w, h: h, p: palette{on: uiColorOn()}, out: os.Stdout}
	// Alternate screen: all TUI/submenu/scan output is confined here,
	// so nothing leaks into the shell scrollback (the post-scan garble).
	fmt.Fprint(os.Stdout, "\x1b[?1049h\x1b[?25l")
	screen.clear()

	// ONE key pump for the whole TUI session. Sub-screens share it.
	pump := startKeyPump(os.Stdin.Fd())

	// Single idempotent cleanup for EVERY exit path (normal, Ctrl+C,
	// SIGTERM/SIGHUP, panic): flush typeahead, stop+wait pump (restores
	// fd flags), leave alternate screen + show cursor, restore termios.
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			tcflushInput(tty.fd)
			pump.stopPump()
			pump.wait()
			fmt.Fprint(os.Stdout, "\x1b[0m\x1b[?25h\x1b[?1049l")
			tty.restore()
		})
	}
	defer func() {
		cleanup()
		if r := recover(); r != nil {
			panic(r)
		}
	}()

	// SIGTERM/SIGHUP: cleanup then exit. SIGINT is NOT registered here:
	// in raw mode Ctrl+C arrives as a key; in canonical submenus the
	// engine's own interrupt handling must run first.
	done := make(chan struct{})
	defer close(done)
	sigc := make(chan os.Signal, 2)
	signal.Notify(sigc, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigc)
	go func() {
		select {
		case sig := <-sigc:
			cleanup()
			if sig == syscall.SIGHUP {
				os.Exit(129)
			}
			os.Exit(143)
		case <-done:
		}
	}()

	// Home screen loop.
	home := homeModel{online: onlineState{checked: false}}
	probeCh := make(chan onlineState, 1)
	go func() { probeCh <- probeOnline(1200 * time.Millisecond) }()

	for {
		select {
		case st := <-probeCh:
			home.online = st
		default:
		}

		screen.draw(renderHome(home, screen.w, screen.h, screen.p))

		var k key
		select {
		case st := <-probeCh:
			home.online = st
			continue
		case kk, ok := <-pump.ch():
			if !ok {
				return true
			}
			k = kk
		case <-time.After(250 * time.Millisecond):
			continue
		}

		if screen.refreshSize(os.Stdout.Fd()) {
			screen.clear()
		}

		switch k.kind {
		case keyCtrlC, keyEsc:
			m.eof = true
			return true
		case keyUp:
			home.move(-1, len(homeItems()))
		case keyDown:
			home.move(1, len(homeItems()))
		case keyEnter:
			if handleHomeChoice(m, tty, screen, pump, home, homeItems()[home.cursor].num) {
				return true
			}
			// Re-probe each time we return to home so the status isn't stale.
			reprobeOnline(probeCh)
		case keyRune:
			if k.r == 'q' || k.r == 'Q' {
				m.eof = true
				return true
			}
			if _, ok := isDigitRune(k.r); ok {
				n, _ := isDigitRune(k.r)
				if handleHomeChoice(m, tty, screen, pump, home, rune('0'+n)) {
					return true
				}
				reprobeOnline(probeCh)
			}
		}
	}
}

// reprobeOnline fires a bounded (concurrent) probe sending its result to
// ch. It never blocks: if ch still holds an old result the stale value is
// replaced or dropped — the next loop redraw will refresh.
func reprobeOnline(ch chan onlineState) {
	// Drain any unconsumed old value first so the new result lands.
	select {
	case <-ch:
	default:
	}
	go func() { probeOnline(1200 * time.Millisecond) }() // warm-up? no:
	// Run the probe and push result into ch (buffered 1, drop if full).
	go func() {
		st := probeOnline(1200 * time.Millisecond)
		select {
		case ch <- st:
		default:
			// a newer result already queued — discard ours
		}
	}()
}

// handleHomeChoice runs one menu item. Returns true if the program exits.
// num is a plain ASCII digit rune ('0'..'9'); Persian digits are mapped
// to ASCII before calling.
func handleHomeChoice(m *menuState, tty *ttyState, screen *uiScreen, pump *keyPump, home homeModel, num rune) bool {
	n, ok := isDigitRune(num)
	if !ok {
		return false
	}
	resetInterrupted()
	switch n {
	case 0:
		m.eof = true
		return true
	case 1:
		runLiveWrap(m, tty, screen, pump, "تست IP (TCP)", func() { m.menuTCPScan() })
	case 2:
		runLiveWrap(m, tty, screen, pump, "تست DNS ریزالورها", func() { m.menuResolverSweep() })
	case 3:
		runLiveWrap(m, tty, screen, pump, "اسکن SNI", func() { m.menuSNIScan() })
	}
	return false
}

// runLiveWrap runs a numbered sub-menu in canonical mode, then returns to
// the TUI. The shared pump is DISABLED for the whole sub-menu so that it
// does not consume stdin bytes while the sub-menu's own bufio prompt
// reads. Because the pump only reads when enabled (poll + non-blocking
// read), disabling leaves bytes untouched in the kernel buffer for
// bufio. After fn() returns the pump is re-enabled and stale decoded keys
// are dropped. Restoring raw mode re-applies termios without clobbering
// the saved original (see ttyState.enterRaw).
func runLiveWrap(m *menuState, tty *ttyState, screen *uiScreen, pump *keyPump, title string, fn func()) {
	pump.setEnabled(false)
	// Give the pump a moment to observe disable before canonical mode
	// exposes stdin to bufio, then drop TUI typeahead.
	time.Sleep(30 * time.Millisecond)
	tcflushInput(tty.fd)
	tty.restore()
	// The pump set O_NONBLOCK on stdin; canonical bufio prompts would
	// read EAGAIN and see instant EOF. Clear it for the sub-menu and
	// restore it for the pump afterwards.
	if fl, err := fcntlGet(tty.fd); err == nil {
		_ = fcntlSet(tty.fd, fl&^oNonblock)
		defer func() { _ = fcntlSet(tty.fd, fl) }()
	}
	screen.clear()
	fmt.Fprintln(os.Stdout, fa("--- "+title+" ---"))
	fn()
	tcflushInput(tty.fd)
	// Re-enter raw mode WITHOUT overwriting the saved original state.
	if err := tty.enterRaw(); err != nil {
		// Could not re-enter raw: still clear/invalidate and re-enable
		// the pump so the session cleanup restores a usable terminal.
		screen.clear()
		pump.setEnabled(true)
		return
	}
	// Drop anything the pump had already decoded before disable took
	// effect (typed during the prompt that bufio did not consume).
	drainPending(pump.ch())
	screen.clear()
	pump.setEnabled(true)
}

// ---------------------------------------------------------------------------
// Auto-hole entry: ONE action that finds open holes.
// ---------------------------------------------------------------------------

// runLiveAutoScan is the primary action. It installs engine hooks so the
// live screen receives progress, then runs the clean-IP scan in a worker
// goroutine while the UI loop pumps keys (shared pump).
func runLiveAutoScan(m *menuState, tty *ttyState, screen *uiScreen, pump *keyPump) {
	cfg := m.cfg
	maxIPs := 200
	ips, err := sampleCleanIPs(maxIPs, 0)
	if err != nil {
		fmt.Fprint(os.Stdout, fa("خطا: "+err.Error())+"\r\n")
		time.Sleep(1500 * time.Millisecond)
		return
	}
	if len(ips) == 0 {
		fmt.Fprint(os.Stdout, fa("هیچ IP هدفی نیست.")+"\r\n")
		time.Sleep(1500 * time.Millisecond)
		return
	}
	jobs := make([]job, 0, len(ips))
	for _, ip := range ips {
		jobs = append(jobs, job{ip: ip, port: 443})
	}
	cfg.out = scanOutName("auto", time.Now())

	findCh := make(chan string, 64)
	warnCh := make(chan string, 16)
	gUI.mu.Lock()
	gUI.model = scanModel{Title: "اسکن خودکار", Total: len(jobs)}
	gUI.mu.Unlock()
	atomic.StoreInt32(&gUI.paused, 0)
	atomic.StoreInt32(&gUI.stopping, 0)
	liveStatsPtr.Store((*liveStats)(nil))

	installHooks(findCh, warnCh)
	defer uninstallHooks()

	type done struct {
		open  []Result
		all   []Result
		total int
	}
	doneCh := make(chan done, 1)
	go func() {
		check := cleanChecker(cfg.timeout)
		cfg.rankCheck = check
		open, all, total := runJobs(jobs, cfg, check)
		doneCh <- done{open, all, total}
	}()

	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()

	var d done
scanLoop:
	for {
		drainHooks()
		// Snapshot from the live stats pointer (poll cadence, not engine tick).
		if v := liveStatsPtr.Load(); v != nil {
			if st, ok := v.(*liveStats); ok && st != nil {
				snap := snapshotStats(st)
				gUI.mu.Lock()
				gUI.model.Snap = snap
				gUI.mu.Unlock()
			}
		}
		gUI.mu.Lock()
		model := gUI.model
		gUI.mu.Unlock()
		screen.draw(renderScan(model, screen.w, screen.h, screen.p))

		select {
		case d = <-doneCh:
			break scanLoop
		case kk, ok := <-pump.ch():
			if !ok {
				atomic.StoreInt32(&gUI.stopping, 1)
				continue
			}
			switch kk.kind {
			case keyCtrlC:
				markInterrupted()
				atomic.StoreInt32(&gUI.stopping, 1)
				gUI.mu.Lock()
				gUI.model.Stopping = true
				gUI.mu.Unlock()
			case keyEsc:
				markInterrupted()
				atomic.StoreInt32(&gUI.stopping, 1)
				gUI.mu.Lock()
				gUI.model.Stopping = true
				gUI.mu.Unlock()
			case keyRune:
				switch kk.r {
				case 'p', 'P':
					var paused bool
					if atomic.LoadInt32(&gUI.paused) == 0 {
						atomic.StoreInt32(&gUI.paused, 1)
						paused = true
					} else {
						atomic.StoreInt32(&gUI.paused, 0)
						paused = false
					}
					gUI.mu.Lock()
					gUI.model.Paused = paused
					gUI.mu.Unlock()
				case 's', 'S':
					markInterrupted()
					atomic.StoreInt32(&gUI.stopping, 1)
					gUI.mu.Lock()
					gUI.model.Stopping = true
					gUI.mu.Unlock()
				}
			}
		case <-ticker.C:
		}
	}

	drainHooks()

	// Show ranking/saving notice before finish() so the screen isn't frozen.
	fmt.Fprint(os.Stdout, "\x1b[2J\x1b[H")
	fmt.Fprintln(os.Stdout, fa("در حال رتبه‌بندی و ذخیره…"))
	screen.clear()

	rs := resultsModel{
		Title:  "نتیجه اسکن خودکار",
		Total:  d.total,
		Open:   len(d.open),
		Interr: wasInterrupted(),
	}
	// Rank: clean (Open==true) first, then by latency.
	sort.SliceStable(d.open, func(i, j int) bool {
		return d.open[i].LatencyMs < d.open[j].LatencyMs
	})
	warns := make([]string, 0, len(d.open))
	for _, r := range d.open {
		det := r.Detail
		if det == "" {
			det = fmt.Sprintf("%dms", r.LatencyMs)
		}
		rs.Rows = append(rs.Rows, resultRow{
			Addr:    fmt.Sprintf("%s:%d", r.IP, r.Port),
			Latency: r.LatencyMs,
			Detail:  det,
		})
		warns = append(warns, fmt.Sprintf("%s:%d", r.IP, r.Port))
	}
	out := strings.TrimSuffix(strings.TrimSpace(cfg.out), ".json")
	if out == "" {
		out = "results"
	}
	rs.Saved = []string{out + ".json", out + "-verdicts.json", out + "-best.txt"}

	// finish() prints to stdout (noise). We show the results screen after,
	// clearing it. The notice above covers rankOpen() latency.
	finish(d.open, d.all, d.total, cfg)
	screen.clear()

	// Results screen key loop — shares the same pump.
	bestList := strings.Join(warns, "\n")
	scroll := 0
	for {
		rs.Scroll = scroll
		screen.draw(renderResults(rs, screen.w, screen.h, screen.p))
		rs.Notice = ""
		var k key
		select {
		case kk, ok := <-pump.ch():
			if !ok {
				return
			}
			k = kk
		case <-time.After(500 * time.Millisecond):
			continue
		}
		switch k.kind {
		case keyEsc, keyEnter, keyCtrlC:
			return
		case keyUp:
			if scroll > 0 {
				scroll--
			}
		case keyDown:
			maxScroll := len(rs.Rows) - 3
			if maxScroll < 0 {
				maxScroll = 0
			}
			if scroll < maxScroll {
				scroll++
			}
		case keyRune:
			switch k.r {
			case 'q', 'Q':
				return
			case 'c', 'C':
				// OSC52 copy of the file paths (or best list) to clipboard.
				clipData := strings.Join(rs.Saved, "\n")
				if len(clipData) == 0 {
					clipData = bestList
				}
				writeOSC52(clipData)
				rs.Notice = "کپی شد (OSC52)"
			}
		}
	}
}

// writeOSC52 writes an OSC52 clipboard escape sequence to stdout. Terminals
// that support it copy the text; others ignore it harmlessly.
func writeOSC52(s string) {
	const maxOSC = 70000
	if len(s) > maxOSC {
		// Trim on a valid boundary (byte slice is fine: base64 will
		// encode whatever bytes remain; clipboard text may be cut).
		s = s[:maxOSC]
	}
	enc := base64.StdEncoding.EncodeToString([]byte(s))
	fmt.Fprintf(os.Stdout, "\x1b]52;c;%s\x07", enc)
}
