package ui

import (
	"strings"
	"testing"
)

// Nothing that can move the cursor, recolour, erase or reorder text
// survives: a value from a snapshot or a config file is shown as plain text.
func TestPrintableDropsEverythingATerminalActsOn(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"plain", "validator-one", "validator-one"},
		{"escape sequence", "\x1b[2Jx", "[2Jx"},
		{"osc title", "\x1b]0;owned\x07name", "]0;ownedname"},
		{"c0 controls", "a\x00b\x07c\x08d\re\nf\tg", "abcdefg"},
		{"delete", "a\x7fb", "ab"},
		{"c1 controls", "a\u009bb\u0085c\u0090d", "abcd"},
		{"lone c1 byte", "a\x9bb", "a�b"},
		{"bidi override", "abc\u202edef\u202c", "abcdef"},
		{"bidi isolates and marks", "\u2066a\u2069\u200eb\u200f\u061cc", "abc"},
		{"zero width and bom", "a\u200bb\u200dc\ufeffd", "abcd"},
		{"line separators", "a\u2028b\u2029c", "abc"},
		{"non-ascii space", "a\u00a0b", "ab"},
		{"letters outside ascii stay", "Zürich 東京", "Zürich 東京"},
		{"outer spaces trimmed", "  name  ", "name"},
		{"empty", "", ""},
	} {
		if got := Printable(tc.in); got != tc.want {
			t.Errorf("%s: Printable(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

func TestPrintableCaps(t *testing.T) {
	long := strings.Repeat("ä", 500)
	if got := Printable(long); got != strings.Repeat("ä", 64) {
		t.Errorf("Printable kept %d runes", len([]rune(got)))
	}
	if got := PrintableN(long, 10); got != strings.Repeat("ä", 10) {
		t.Errorf("PrintableN(10) kept %d runes", len([]rune(got)))
	}
	if got := PrintableN("abc", 200); got != "abc" {
		t.Errorf("short value changed: %q", got)
	}
	// dropped characters do not count towards the cap
	if got := PrintableN(strings.Repeat("\x1b", 100)+"abc", 3); got != "abc" {
		t.Errorf("controls counted: %q", got)
	}
	if got := PrintableN("abc", 0); got != "" {
		t.Errorf("zero cap: %q", got)
	}
}
