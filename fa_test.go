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
	if len([]rune(got)) < 3 || string([]rune(got)[1:3]) != "IP" {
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
