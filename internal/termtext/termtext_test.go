// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package termtext

import "testing"

// u spells a rune by number, so that the test source stays ASCII.
func u(r rune) string { return string(r) }

func TestLine(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"alice", "alice"},
		{"laptop/alice", "laptop/alice"},
		{"J" + u(0xfc) + "rgen", "J" + u(0xfc) + "rgen"},
		{"a\x1b[31mb", "a?[31mb"},
		{"a\nb\tc", "a?b?c"},
		{"a" + u(0x85) + "b" + u(0x9b) + "c", "a?b?c"},
		{"a\x7fb", "a?b"},
		{"evil" + u(0x202e) + "gnp.exe", "evil?gnp.exe"},
		{"a" + u(0x2066) + "b" + u(0x2069) + "c", "a?b?c"},
		{"zero" + u(0x200b) + "width" + u(0x200d) + "x", "zero?width?x"},
		{"rtl" + u(0x200f) + "mark" + u(0xfeff), "rtl?mark?"},
		{"line" + u(0x2028) + "para" + u(0x2029) + "end", "line?para?end"},
		{"bad\xffbyte", "bad?byte"},
		{"keep" + u(0xfffd), "keep" + u(0xfffd)},
	} {
		if got := Line(tc.in); got != tc.want {
			t.Errorf("Line(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestTextKeepsLineEnds(t *testing.T) {
	if got := Text("a\x1bb\nc" + u(0x202e) + "d\n"); got != "a?b\nc?d\n" {
		t.Errorf("Text = %q", got)
	}
}

func TestJoin(t *testing.T) {
	if got := Join([]string{"a\nb", "c\x1b", "‮d"}, ", "); got != "a?b, c?, ?d" {
		t.Errorf("got %q", got)
	}
	if got := Join(nil, ", "); got != "" {
		t.Errorf("nil: %q", got)
	}
}
