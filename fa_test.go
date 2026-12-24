package main

import "testing"

func TestFaReshapeNoPersian(t *testing.T) {
	if got := faReshape("OPEN 1.2.3.4:443"); got != "OPEN 1.2.3.4:443" {
		t.Fatalf("latin changed: %q", got)
	}
}

func TestFaReshapeShapesAndReverses(t *testing.T) {
	// سلام: س(initial) ل(medial) ا(final) م(isolated after ا)
	// visual order is the reverse: م ا ل س with those forms.
	want := string([]rune{0xFEE1, 0xFE8E, 0xFEE0, 0xFEB3})
	if got := faReshape("سلام"); got != want {
		t.Fatalf("سلام -> %U, want %U", []rune(got), []rune(want))
	}
}

func TestFaReshapeWordOrder(t *testing.T) {
	// Two words: visual order puts the second word first.
	got := faReshape("تست IP")
	// RTL visual order: the Persian word sits on the right, the
	// Latin run to its left, still readable as "IP".
	if len([]rune(got)) < 3 || string([]rune(got)[0:3]) != "IP " {
		t.Fatalf("تست IP -> %q (%U)", got, []rune(got))
	}
}

func TestFaReshapeZWNJBreaksJoining(t *testing.T) {
	// می‌شود: ی must not join to ش across the ZWNJ, so ش is initial,
	// not medial.
	got := []rune(faReshape("می‌شود"))
	for _, r := range got {
		if r == 0xFEB8 { // ش medial
			t.Fatalf("ش shaped medial across ZWNJ: %U", got)
		}
		if r == '‌' {
			t.Fatalf("ZWNJ leaked into output: %U", got)
		}
	}
}

func TestFaReshapePersianDigitsAndMultiline(t *testing.T) {
	if got := faReshape("از ۱۰ ثانیه"); !containsRunes(got, "۱۰") {
		t.Fatalf("persian digits reversed: %q", got)
	}
	got := faReshape("سلام\nدنیا")
	lines := 0
	for _, r := range got {
		if r == '\n' {
			lines++
		}
		if r == 0 {
			t.Fatalf("NUL in output: %U", []rune(got))
		}
	}
	if lines != 1 {
		t.Fatalf("multiline lost newline: %q", got)
	}
	if got := faReshape("شیء"); containsRunes(got, "\x00") {
		t.Fatalf("hamza produced NUL: %U", []rune(got))
	}
}

func containsRunes(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func TestFaToggle(t *testing.T) {
	t.Setenv("TERMUX_VERSION", "1")
	t.Setenv("SHAHRAH_FA", "raw")
	if faNeedsReshape() {
		t.Fatal("SHAHRAH_FA=raw must disable shaping even on Termux")
	}
	t.Setenv("SHAHRAH_FA", "shaped")
	if !faNeedsReshape() {
		t.Fatal("SHAHRAH_FA=shaped must enable shaping")
	}
	t.Setenv("SHAHRAH_FA", "auto")
	if !faNeedsReshape() {
		t.Fatal("auto on Termux must shape")
	}
	t.Setenv("TERMUX_VERSION", "")
	t.Setenv("PREFIX", "")
	t.Setenv("HOME", "/root")
	t.Setenv("OUTAGE_FA_RESHAPE", "")
	if faNeedsReshape() {
		t.Fatal("auto off Termux must stay raw")
	}
}
