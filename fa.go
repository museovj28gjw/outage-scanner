package main

// Persian display fix for terminals without bidi/shaping (Termux).
//
// Termux renders Persian left-to-right with disconnected letters, so
// menu words look reversed. When TERMUX_VERSION is set (or
// OUTAGE_FA_RESHAPE=1), fa() converts a logical-order Persian string
// to visual order: letters are replaced with their Arabic presentation
// forms (isolated/initial/medial/final) and each Persian run is
// reversed, with run order flipped around embedded Latin/digits.
// Everywhere else fa() is the identity, so normal terminals that do
// their own shaping are untouched.

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// faForms maps a Persian/Arabic letter to its presentation forms:
// [isolated, final, initial, medial]. Initial/medial are 0 for
// right-joining-only letters (they never connect to the next letter).
var faForms = map[rune][4]rune{
	'ء': {0xFE80, 0, 0, 0},
	'آ': {0xFE81, 0xFE82, 0, 0},
	'أ': {0xFE83, 0xFE84, 0, 0},
	'ؤ': {0xFE85, 0xFE86, 0, 0},
	'إ': {0xFE87, 0xFE88, 0, 0},
	'ئ': {0xFE89, 0xFE8A, 0xFE8B, 0xFE8C},
	'ا': {0xFE8D, 0xFE8E, 0, 0},
	'ب': {0xFE8F, 0xFE90, 0xFE91, 0xFE92},
	'ة': {0xFE93, 0xFE94, 0, 0},
	'ت': {0xFE95, 0xFE96, 0xFE97, 0xFE98},
	'ث': {0xFE99, 0xFE9A, 0xFE9B, 0xFE9C},
	'ج': {0xFE9D, 0xFE9E, 0xFE9F, 0xFEA0},
	'ح': {0xFEA1, 0xFEA2, 0xFEA3, 0xFEA4},
	'خ': {0xFEA5, 0xFEA6, 0xFEA7, 0xFEA8},
	'د': {0xFEA9, 0xFEAA, 0, 0},
	'ذ': {0xFEAB, 0xFEAC, 0, 0},
	'ر': {0xFEAD, 0xFEAE, 0, 0},
	'ز': {0xFEAF, 0xFEB0, 0, 0},
	'س': {0xFEB1, 0xFEB2, 0xFEB3, 0xFEB4},
	'ش': {0xFEB5, 0xFEB6, 0xFEB7, 0xFEB8},
	'ص': {0xFEB9, 0xFEBA, 0xFEBB, 0xFEBC},
	'ض': {0xFEBD, 0xFEBE, 0xFEBF, 0xFEC0},
	'ط': {0xFEC1, 0xFEC2, 0xFEC3, 0xFEC4},
	'ظ': {0xFEC5, 0xFEC6, 0xFEC7, 0xFEC8},
	'ع': {0xFEC9, 0xFECA, 0xFECB, 0xFECC},
	'غ': {0xFECD, 0xFECE, 0xFECF, 0xFED0},
	'ف': {0xFED1, 0xFED2, 0xFED3, 0xFED4},
	'ق': {0xFED5, 0xFED6, 0xFED7, 0xFED8},
	'ك': {0xFED9, 0xFEDA, 0xFEDB, 0xFEDC},
	'ل': {0xFEDD, 0xFEDE, 0xFEDF, 0xFEE0},
	'م': {0xFEE1, 0xFEE2, 0xFEE3, 0xFEE4},
	'ن': {0xFEE5, 0xFEE6, 0xFEE7, 0xFEE8},
	'ه': {0xFEE9, 0xFEEA, 0xFEEB, 0xFEEC},
	'و': {0xFEED, 0xFEEE, 0, 0},
	'ى': {0xFEEF, 0xFEF0, 0, 0},
	'ي': {0xFEF1, 0xFEF2, 0xFEF3, 0xFEF4},
	'پ': {0xFB56, 0xFB57, 0xFB58, 0xFB59},
	'چ': {0xFB7A, 0xFB7B, 0xFB7C, 0xFB7D},
	'ژ': {0xFB8A, 0xFB8B, 0, 0},
	'ک': {0xFB8E, 0xFB8F, 0xFB90, 0xFB91},
	'گ': {0xFB92, 0xFB93, 0xFB94, 0xFB95},
	'ی': {0xFBFC, 0xFBFD, 0xFBFE, 0xFBFF},
}

// faDualJoining reports whether the letter connects to the NEXT letter.
func faDualJoining(r rune) bool {
	f, ok := faForms[r]
	return ok && f[2] != 0
}

func faIsLetter(r rune) bool {
	_, ok := faForms[r]
	return ok
}

// faShapeRun shapes one Persian run (may contain spaces/punctuation)
// and returns it in visual (reversed) order.
func faShapeRun(run []rune) string {
	shaped := make([]rune, 0, len(run))
	for i, r := range run {
		if r == '‌' { // ZWNJ: breaks joining, not displayed
			continue
		}
		forms, ok := faForms[r]
		if !ok {
			shaped = append(shaped, faMirror(r))
			continue
		}
		// Connects to previous letter if the previous letter is
		// dual-joining and directly adjacent (no space/ZWNJ between).
		prevJoin := i > 0 && faDualJoining(run[i-1])
		// Connects to next letter if this letter is dual-joining and
		// the next rune is a letter directly adjacent.
		nextJoin := faDualJoining(r) && i+1 < len(run) && faIsLetter(run[i+1])
		pick := func(i int) rune {
			if forms[i] == 0 {
				return forms[0]
			}
			return forms[i]
		}
		switch {
		case prevJoin && nextJoin:
			shaped = append(shaped, pick(3)) // medial
		case prevJoin:
			shaped = append(shaped, pick(1)) // final
		case nextJoin:
			shaped = append(shaped, pick(2)) // initial
		default:
			shaped = append(shaped, forms[0]) // isolated
		}
	}
	// Reverse to visual order.
	for i, j := 0, len(shaped)-1; i < j; i, j = i+1, j-1 {
		shaped[i], shaped[j] = shaped[j], shaped[i]
	}
	return string(shaped)
}

func faMirror(r rune) rune {
	switch r {
	case '(':
		return ')'
	case ')':
		return '('
	case '[':
		return ']'
	case ']':
		return '['
	}
	return r
}

// faReshape converts logical-order text with Persian to visual order.
// Latin/digit runs keep their internal order; run order is flipped.
func faReshape(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = faReshapeLine(l)
	}
	return strings.Join(lines, "\n")
}

func faReshapeLine(s string) string {
	runes := []rune(s)
	hasFa := false
	for _, r := range runes {
		if faIsLetter(r) {
			hasFa = true
			break
		}
	}
	if !hasFa {
		return s
	}
	// Split into runs: Persian (letters, ZWNJ, and neutrals between
	// Persian) vs other. A neutral stretch joins the Persian run
	// only when Persian follows it.
	type run struct {
		fa   bool
		text []rune
	}
	var runs []run
	i := 0
	for i < len(runes) {
		if faIsLetter(runes[i]) || runes[i] == '‌' {
			j := i
			for j < len(runes) {
				if faIsLetter(runes[j]) || runes[j] == '‌' {
					j++
					continue
				}
				// Neutral stretch: include it only if Persian
				// resumes after it (spaces between words, etc.),
				// but stop before Latin/digits.
				k := j
				for k < len(runes) && !faIsLetter(runes[k]) && !faIsLatinDigit(runes[k]) {
					k++
				}
				if k < len(runes) && faIsLetter(runes[k]) {
					j = k
					continue
				}
				break
			}
			runs = append(runs, run{true, runes[i:j]})
			i = j
		} else {
			j := i
			for j < len(runes) && !faIsLetter(runes[j]) && runes[j] != '‌' {
				j++
			}
			seg := runes[i:j]
			lead := 0
			for lead < len(seg) && seg[lead] == ' ' {
				lead++
			}
			trail := len(seg)
			for trail > lead && seg[trail-1] == ' ' {
				trail--
			}
			if lead > 0 {
				runs = append(runs, run{false, seg[:lead]})
			}
			if trail > lead {
				runs = append(runs, run{false, seg[lead:trail]})
			}
			if trail < len(seg) {
				runs = append(runs, run{false, seg[trail:]})
			}
			i = j
		}
	}
	var b strings.Builder
	for idx := len(runs) - 1; idx >= 0; idx-- {
		r := runs[idx]
		if r.fa {
			b.WriteString(faShapeRun(r.text))
		} else {
			// Mirror brackets in non-Persian runs too: in an RTL
			// line "(TCP)" still reads correctly left-to-right,
			// so only mirror when the run is pure punctuation.
			b.WriteString(string(r.text))
		}
	}
	return b.String()
}

func faIsLatinDigit(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
		(r >= '۰' && r <= '۹') || (r >= '٠' && r <= '٩')
}

// faNeedsReshape: Termux has no bidi/shaping, so Persian must be
// shaped to presentation forms + visual order there; raw logical
// Persian renders disconnected/reversed in Termux. SHAHRAH_FA=raw
// forces raw, =shaped forces shaping, =auto (default) shapes only on
// Termux. Legacy OUTAGE_FA_RESHAPE=1/0 still works; SHAHRAH_FA wins.
func faNeedsReshape() bool {
	switch os.Getenv("SHAHRAH_FA") {
	case "raw":
		return false
	case "shaped":
		return true
	}
	switch os.Getenv("OUTAGE_FA_RESHAPE") {
	case "1":
		return true
	case "0":
		return false
	}
	if os.Getenv("TERMUX_VERSION") != "" {
		return true
	}
	// Older Termux builds may not set TERMUX_VERSION; PREFIX/HOME
	// still point inside the Termux app sandbox.
	return strings.Contains(os.Getenv("PREFIX"), "com.termux") ||
		strings.Contains(os.Getenv("HOME"), "com.termux")
}

// fa prepares a display string for the current terminal.
func fa(s string) string {
	if !faNeedsReshape() {
		return s
	}
	return faReshape(faWrap(s, termWidth()))
}

// termWidth: real terminal columns (ioctl), then $COLUMNS, else 40 on a
// phone (Termux) / 80 elsewhere.
func termWidth() int {
	var ws struct{ Row, Col, X, Y uint16 }
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, os.Stdout.Fd(), syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&ws))); e == 0 && ws.Col >= 20 {
		return int(ws.Col)
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c >= 20 {
		return c
	}
	if isTermux() {
		return 40
	}
	return 80
}

// faWrap word-wraps LOGICAL text (before reshaping, so words stay whole
// and the visual order of each line is right — B12). Lines that already
// fit, and lines without spaces, are left alone.
func faWrap(s string, width int) string {
	if width < 20 {
		return s
	}
	lines := strings.Split(s, "\n")
	var out []string
	for _, l := range lines {
		if len([]rune(l)) <= width {
			out = append(out, l)
			continue
		}
		cur := ""
		for _, w := range strings.Fields(l) {
			if cur == "" {
				cur = w
			} else if len([]rune(cur))+1+len([]rune(w)) <= width {
				cur += " " + w
			} else {
				out = append(out, cur)
				cur = w
			}
		}
		if cur != "" {
			out = append(out, cur)
		}
	}
	return strings.Join(out, "\n")
}
