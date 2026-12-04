// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package termtext makes names from certificates, the coordinator and
// the journal safe to print on a terminal.
package termtext

import (
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Line returns s with every rune that could move the cursor, change the
// terminal's state or reorder the text replaced by "?": C0 and C1
// controls, DEL, Unicode format characters (bidirectional overrides and
// isolates, zero-width characters), line and paragraph separators, and
// bytes that are not UTF-8.
func Line(s string) string {
	if safe(s) {
		return s
	}
	var b strings.Builder
	for i, r := range s {
		if bad(r) || (r == utf8.RuneError && !validAt(s, i)) {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}

func safe(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if bad(r) {
			return false
		}
	}
	return true
}

func bad(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// validAt reports whether the RuneError at s[i] is the encoded U+FFFD
// itself rather than an invalid byte.
func validAt(s string, i int) bool {
	_, n := utf8.DecodeRuneInString(s[i:])
	return n == 3
}

// Join is strings.Join of Line of each element.
func Join(ss []string, sep string) string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = Line(s)
	}
	return strings.Join(out, sep)
}

// Text is Line for each line of s: line ends are kept.
func Text(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = Line(l)
	}
	return strings.Join(lines, "\n")
}

// Writer passes every write through Text. Each write must hold whole
// UTF-8 sequences, as one fmt.Fprint call does.
type Writer struct{ W io.Writer }

func (w Writer) Write(p []byte) (int, error) {
	if _, err := io.WriteString(w.W, Text(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}
