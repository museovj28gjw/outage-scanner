package main

import (
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// ---------------------------------------------------------------------------
// Bars / padding / clip
// ---------------------------------------------------------------------------

func TestBarWidths(t *testing.T) {
	cases := []struct {
		pct, w int
		want   string
	}{
		{0, 10, "[----------]"},
		{50, 10, "[#####-----]"},
		{100, 10, "[##########]"},
		{120, 10, "[##########]"},
		{-5, 10, "[----------]"},
	}
	for _, c := range cases {
		if got := bar(c.pct, c.w); got != c.want {
			t.Errorf("bar(%d,%d)=%q want %q", c.pct, c.w, got, c.want)
		}
	}
}

func TestHRAndClip(t *testing.T) {
	if got := hr(5); got != "─────" {
		t.Fatalf("hr(5)=%q", got)
	}
	if got := clip("hello", 5); got != "hello" {
		t.Fatalf("clip exact=%q", got)
	}
	if got := clip("hello", 3); got != "he…" {
		t.Fatalf("clip short=%q", got)
	}
	if got := clip("hello", 0); got != "" {
		t.Fatalf("clip 0=%q", got)
	}
}

// ---------------------------------------------------------------------------
// Key decoder
// ---------------------------------------------------------------------------

func TestDecodeKeysArrows(t *testing.T) {
	got := decodeKeys([]byte("\x1b[A\x1b[B\x1b[C\x1b[D"))
	want := []keyKind{keyUp, keyDown, keyRight, keyLeft}
	if len(got) != len(want) {
		t.Fatalf("len=%d want %d (%v)", len(got), len(want), got)
	}
	for i, k := range got {
		if k.kind != want[i] {
			t.Errorf("key %d = %v want %v", i, k.kind, want[i])
		}
	}
}

func TestDecodeKeysBasic(t *testing.T) {
	got := decodeKeys([]byte("1\r\x03\x7f"))
	if len(got) != 4 {
		t.Fatalf("len=%d: %v", len(got), got)
	}
	if got[0].kind != keyRune || got[0].r != '1' {
		t.Errorf("digit: %v", got[0])
	}
	if got[1].kind != keyEnter {
		t.Errorf("enter: %v", got[1])
	}
	if got[2].kind != keyCtrlC {
		t.Errorf("ctrl-c: %v", got[2])
	}
	if got[3].kind != keyBackspace {
		t.Errorf("backspace: %v", got[3])
	}
}

func TestDecodeKeysPersian(t *testing.T) {
	// Persian digit ۳ = U+06F3 = D9 B3
	got := decodeKeys([]byte("۳"))
	if len(got) != 1 || got[0].kind != keyRune || got[0].r != '۳' {
		t.Fatalf("persian digit: %v", got)
	}
}

func TestIsDigitRune(t *testing.T) {
	for _, r := range []rune{'3', '۳', '٣'} {
		n, ok := isDigitRune(r)
		if !ok || n != 3 {
			t.Errorf("isDigitRune(%q)=%d,%v", r, n, ok)
		}
	}
	if _, ok := isDigitRune('x'); ok {
		t.Error("'x' should not be a digit")
	}
}

// ---------------------------------------------------------------------------
// Home model + render
// ---------------------------------------------------------------------------

func TestHomeMoveWraps(t *testing.T) {
	h := homeModel{}
	h.move(-1, 4)
	if h.cursor != 3 {
		t.Fatalf("wrap up: %d", h.cursor)
	}
	h.move(1, 4)
	if h.cursor != 0 {
		t.Fatalf("wrap down: %d", h.cursor)
	}
}

func TestRenderHomeHasBranding(t *testing.T) {
	p := palette{on: false}
	lines := renderHome(homeModel{online: onlineState{checked: true, up: true, via: "1.1.1.1:443"}}, 60, 20, p)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "شاهراه آزاد") {
		t.Errorf("brand name missing:\n%s", joined)
	}
	if !strings.Contains(joined, "https://t.me/ShahrahAzad") {
		t.Errorf("channel missing:\n%s", joined)
	}
	if strings.Contains(joined, "اسکن خودکار") {
		t.Errorf("auto scan must not be in home menu:\n%s", joined)
	}
	for _, want := range []string{"1)", "2)", "3)", "0)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("menu number %q missing:\n%s", want, joined)
		}
	}
}

func TestRenderHomeStatus(t *testing.T) {
	p := palette{on: false}
	up := strings.Join(renderHome(homeModel{online: onlineState{checked: true, up: true}}, 60, 20, p), "\n")
	if !strings.Contains(up, "آنلاین") {
		t.Errorf("online status missing:\n%s", up)
	}
	down := strings.Join(renderHome(homeModel{online: onlineState{checked: true, up: false}}, 60, 20, p), "\n")
	if !strings.Contains(down, "آفلاین") {
		t.Errorf("offline status missing:\n%s", down)
	}
}

// NO_COLOR plain fallback: no escape codes leak through when palette is off.
func TestPlainNoEscapes(t *testing.T) {
	p := palette{on: false}
	for _, lines := range [][]string{
		renderHome(homeModel{}, 60, 20, p),
		renderScan(scanModel{Title: "x"}, 60, 20, p),
		renderResults(resultsModel{Title: "r"}, 60, 20, p),
	} {
		for _, l := range lines {
			if strings.Contains(l, "\x1b[") {
				t.Errorf("escape leaked with palette off: %q", l)
			}
		}
	}
}

// Red must only appear on warnings: home screen must never be red.
func TestNoRedOnHome(t *testing.T) {
	p := palette{on: true}
	// Force red via the constant: any occurrence of \x1b[1;31 on home is a bug.
	lines := renderHome(homeModel{online: onlineState{checked: true, up: false}}, 80, 24, p)
	for _, l := range lines {
		if strings.Contains(l, uiRed) {
			t.Errorf("red on home screen: %q", l)
		}
	}
}

// ---------------------------------------------------------------------------
// Live scan screen
// ---------------------------------------------------------------------------

func TestScanAddFindCap(t *testing.T) {
	s := scanModel{}
	for i := 0; i < 20; i++ {
		s.addFind("1.2.3.4:443")
	}
	if len(s.Finds) != maxLiveFinds {
		t.Fatalf("finds cap: %d", len(s.Finds))
	}
}

func TestScanAddWarnCap(t *testing.T) {
	s := scanModel{}
	for i := 0; i < 10; i++ {
		s.addWarn("w")
	}
	if len(s.Warns) != maxLiveWarn {
		t.Fatalf("warns cap: %d", len(s.Warns))
	}
}

func TestRenderScanShowsNumbers(t *testing.T) {
	p := palette{on: false}
	m := scanModel{
		Title: "اسکن خودکار",
		Snap: scanSnap{
			Total: 1000, Done: 250, Open: 4,
			Pct: 25, Speed: 12, ETA: "1 دقیقه",
			Elapsed: "20 ثانیه",
		},
		Finds: []string{"1.1.1.1:443"},
	}
	lines := renderScan(m, 70, 22, p)
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"۲۵۰", "۱۰۰۰", "۴", "۲۵٪", "1.1.1.1:443"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
}

func TestETAText(t *testing.T) {
	if got := etaText(0, 100, 0); got != "—" {
		t.Errorf("zero speed: %q", got)
	}
	if got := etaText(10, 100, 100); got != "—" {
		t.Errorf("done: %q", got)
	}
	if got := etaText(100, 100, 0); !strings.Contains(got, "ثانیه") {
		t.Errorf("short eta: %q", got)
	}
}

// ---------------------------------------------------------------------------
// Results screen
// ---------------------------------------------------------------------------

func TestRenderResultsNoFinds(t *testing.T) {
	p := palette{on: false}
	lines := renderResults(resultsModel{Title: "r", Total: 10, Open: 0}, 60, 20, p)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "هیچ نتیجه‌ای پیدا نشد") {
		t.Errorf("expected empty-finds notice:\n%s", joined)
	}
}

func TestRenderResultsListing(t *testing.T) {
	p := palette{on: false}
	rs := resultsModel{
		Title: "r",
		Rows: []resultRow{
			{Addr: "1.1.1.1:443", Detail: "colo=FRA"},
			{Addr: "8.8.8.8:443", Detail: "colo=AMS"},
		},
		Total: 10, Open: 2,
		Saved: []string{"results-auto.json"},
	}
	lines := renderResults(rs, 70, 22, p)
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"1.1.1.1:443", "8.8.8.8:443", "results-auto.json"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
}

// ---------------------------------------------------------------------------
// Engine hook: nil = old behaviour
// ---------------------------------------------------------------------------

func TestSnapshotStats(t *testing.T) {
	st := newLiveStats(100)
	st.done.Store(50)
	st.open.Store(3)
	snap := snapshotStats(st)
	if snap.Total != 100 || snap.Done != 50 || snap.Open != 3 {
		t.Fatalf("snapshot: %+v", snap)
	}
	if snap.Pct != 50 {
		t.Fatalf("pct: %v", snap.Pct)
	}
	if snap.ETA == "" {
		t.Fatal("empty ETA")
	}
}

func TestHooksAreNilByDefault(t *testing.T) {
	// Fresh process state: no UI is running, so the CLI path must not be
	// intercepted. uiProgress must be nil until installHooks is called.
	if uiProgress != nil {
		t.Fatalf("uiProgress should be nil outside a TUI session")
	}
}

// ---------------------------------------------------------------------------
// probeOnline (may be skipped on offline hosts — must not fail)
// ---------------------------------------------------------------------------

func TestProbeOnlineNeverPanics(t *testing.T) {
	st := probeOnline(300 * time.Millisecond)
	if !st.checked {
		t.Fatal("checked should always be true")
	}
	// No assertion on up/down: network state in the test env is unknown.
}

func TestDecodeOne_ESCAndCSI(t *testing.T) {
	k, n, more := decodeOne([]byte{0x1b})
	if !more || n != 0 || k.kind != keyNone {
		t.Fatalf("lone ESC should needMore")
	}
	k, n, more = decodeOne([]byte{0x1b, '['})
	if !more {
		t.Fatalf("partial CSI should needMore")
	}
	k, n, more = decodeOne([]byte{'A'})
	_ = k
	_ = n
	_ = more
	k, n, more = decodeOne([]byte{0x1b, '[', 'A'})
	if more || k.kind != keyUp || n != 3 {
		t.Fatalf("CSI up got %+v n=%d more=%v", k, n, more)
	}
	k, n, more = decodeOne([]byte{0x1b, 'x'})
	if more || k.kind != keyEsc || n != 1 {
		t.Fatalf("ESC+x should be ESC consumed 1: %+v n=%d", k, n)
	}
}

func TestDecodeOne_UTF8PersianDigit(t *testing.T) {
	b := []byte("۱") // U+06F1
	if utf8.FullRune(b[:1]) {
		t.Fatalf("prefix should be incomplete")
	}
	k, n, more := decodeOne(b)
	if more || k.kind != keyRune || k.r != '۱' || n != len(b) {
		t.Fatalf("got %+v n=%d more=%v", k, n, more)
	}
}

func TestClipANSI(t *testing.T) {
	s := "\x1b[1;31mhello\x1b[0m"
	got := clip(s, 3)
	// visible "hel" + ellipsis; ANSI carried, width counted only visible
	if strings.Contains(got, "\x1b") == false {
		t.Fatalf("ANSI lost: %q", got)
	}
	if !strings.HasPrefix(got, "\x1b[1;31m") {
		t.Fatalf("prefix lost: %q", got)
	}
	// visible length without escapes should be <= 4 (3 + ellipsis)
	vis := clip(stripANSI(got), 100)
	if len([]rune(vis)) > 4 {
		t.Fatalf("visible too long: %q", vis)
	}
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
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
			} else if j < len(s) {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func TestRenderHome_ChannelOnce(t *testing.T) {
	lines := renderHome(homeModel{}, 80, 30, palette{on: false})
	n := 0
	for _, l := range lines {
		if strings.Contains(l, "https://t.me/ShahrahAzad") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("channel URL appears %d times, want 1", n)
	}
}

func TestRenderResults_SavedPathAndChannelOnce(t *testing.T) {
	rs := resultsModel{
		Title: "x", Total: 2, Open: 1,
		Rows:  []resultRow{{Addr: "1.2.3.4:443", Detail: "10ms"}},
		Saved: []string{"out/res.json"},
	}
	lines := renderResults(rs, 80, 30, palette{on: false})
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "out/res.json") {
		t.Fatalf("saved path missing")
	}
	if strings.Count(joined, "https://t.me/ShahrahAzad") != 1 {
		t.Fatalf("channel URL should appear exactly once")
	}
}

func TestPump_ArrowEscAlonePersianDigit(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	p := startKeyPump(r.Fd())
	defer p.stopPump()
	read := func() key {
		select {
		case k := <-p.ch():
			return k
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting key")
			return key{}
		}
	}
	// arrow CSI
	w.Write([]byte("\x1b[A"))
	if k := read(); k.kind != keyUp {
		t.Fatalf("arrow: %+v", k)
	}
	// persian digit
	w.Write([]byte("۲"))
	if k := read(); k.kind != keyRune || k.r != '۲' {
		t.Fatalf("persian: %+v", k)
	}
	// ESC alone must be flushed after grace
	w.Write([]byte{0x1b})
	if k := read(); k.kind != keyEsc {
		t.Fatalf("esc alone: %+v", k)
	}
	w.Close()
}

func TestPump_DisableNoSteal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	p := startKeyPump(r.Fd())
	defer p.stopPump()
	p.setEnabled(false)
	time.Sleep(30 * time.Millisecond)
	w.Write([]byte("ok\n"))
	// pump must not consume while disabled
	select {
	case k := <-p.ch():
		t.Fatalf("pump stole key while disabled: %+v", k)
	case <-time.After(150 * time.Millisecond):
	}
	// bytes still in pipe: read directly
	buf := make([]byte, 16)
	n, _ := r.Read(buf)
	if n != 3 || string(buf[:n]) != "ok\n" {
		t.Fatalf("bytes missing from pipe: %q", buf[:n])
	}
	// re-enable and send a key
	p.setEnabled(true)
	w.Write([]byte("z"))
	select {
	case k := <-p.ch():
		if k.kind != keyRune || k.r != 'z' {
			t.Fatalf("got %+v", k)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout after re-enable")
	}
	w.Close()
}

func TestRawSupportedAndroid(t *testing.T) {
	for _, c := range []struct {
		goos, goarch string
		want         bool
	}{
		{"android", "arm64", true},
		{"linux", "arm64", true},
		{"linux", "amd64", true},
		{"darwin", "arm64", false},
		{"android", "386", false},
	} {
		if got := rawSupported(c.goos, c.goarch); got != c.want {
			t.Fatalf("rawSupported(%s,%s)=%v want %v", c.goos, c.goarch, got, c.want)
		}
	}
}

// Home menu: exactly the 3 existing features + exit, renumbered 1,2,3,0.
// No auto-scan entry (removed at Arin's direction: too early).
func TestHomeItemsNoAutoScan(t *testing.T) {
	items := homeItems()
	if len(items) != 4 {
		t.Fatalf("home items = %d, want 4", len(items))
	}
	wantNums := []rune{'1', '2', '3', '0'}
	for i, it := range items {
		if it.num != wantNums[i] {
			t.Errorf("item %d num=%c want %c", i, it.num, wantNums[i])
		}
		if strings.Contains(it.label, "خودکار") {
			t.Errorf("auto entry still present: %q", it.label)
		}
	}
}

// clear() must reset the dedupe cache: after external writes (submenu
// output / finish dump) an unchanged frame must repaint, not stay blank.
func TestScreenClearResetsDedupe(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	u := &uiScreen{w: 40, h: 10, p: palette{on: false}, out: w}
	frame := []string{"hello", "world"}
	u.draw(frame)
	u.draw(frame) // deduped: no second write
	u.clear()
	u.draw(frame) // must write again after clear
	buf := make([]byte, 4096)
	_ = w.Close()
	n, _ := r.Read(buf)
	out := string(buf[:n])
	if strings.Count(out, "hello") != 2 {
		t.Fatalf("hello written %d times, want 2 (dedupe + repaint after clear): %q", strings.Count(out, "hello"), out)
	}
	if !strings.Contains(out, "\x1b[2J") {
		t.Fatalf("clear sequence missing: %q", out)
	}
}
