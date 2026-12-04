// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package packaging

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	mdLink    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	notAnchor = regexp.MustCompile(`[^\p{L}\p{N} _-]`)
)

// anchors returns the anchors GitHub gives the headings of a page.
func anchors(text string) map[string]bool {
	out := map[string]bool{}
	for _, l := range strings.Split(stripFences(text), "\n") {
		h := strings.TrimLeft(l, "#")
		if h == l || !strings.HasPrefix(h, " ") {
			continue
		}
		a := strings.ToLower(strings.TrimSpace(h))
		a = strings.ReplaceAll(notAnchor.ReplaceAllString(a, ""), " ", "-")
		base := a
		for i := 1; out[a]; i++ {
			a = base + "-" + strconv.Itoa(i)
		}
		out[a] = true
	}
	return out
}

// stripFences blanks fenced code blocks, which hold no links or headings.
func stripFences(text string) string {
	lines := strings.Split(text, "\n")
	in := false
	for i, l := range lines {
		fence := strings.HasPrefix(strings.TrimLeft(l, " "), "```")
		if fence || in {
			lines[i] = ""
		}
		in = in != fence
	}
	return strings.Join(lines, "\n")
}

// htmlComment is a comment in a page: a link in one is not a link.
var htmlComment = regexp.MustCompile(`(?s)<!--.*?-->`)

// TestDocLinks checks every relative link of the documentation: the
// target exists, and an anchor names a heading of the target page.
func TestDocLinks(t *testing.T) {
	root := repoRoot(t)
	pages := []string{"README.md", "SECURITY.md", "CHANGELOG.md"}
	for _, g := range []string{"docs/*.md", "docs/*/*.md", "examples/*/README.md"} {
		m, _ := filepath.Glob(filepath.Join(root, g))
		for _, p := range m {
			rel, _ := filepath.Rel(root, p)
			pages = append(pages, rel)
		}
	}
	for _, page := range pages {
		data, err := os.ReadFile(filepath.Join(root, page))
		if err != nil {
			t.Fatal(err)
		}
		text := htmlComment.ReplaceAllString(stripFences(string(data)), "")
		for _, m := range mdLink.FindAllStringSubmatch(text, -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			file, anchor, _ := strings.Cut(target, "#")
			path := filepath.Join(root, page)
			if file != "" {
				path = filepath.Join(filepath.Dir(path), file)
			}
			fi, err := os.Stat(path)
			if err != nil {
				t.Errorf("%s: %s: no such file", page, target)
				continue
			}
			if anchor == "" || fi.IsDir() {
				continue
			}
			if body, _ := os.ReadFile(path); !anchors(string(body))[anchor] {
				t.Errorf("%s: %s: no such heading", page, target)
			}
		}
	}
}
