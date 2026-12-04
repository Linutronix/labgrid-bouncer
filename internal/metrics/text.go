// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package metrics writes the daemon's metrics in Prometheus's text
// exposition format, to a file node_exporter's textfile collector
// reads, and parses that format back for tests and checks.
package metrics

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Metric types.
const (
	Counter = "counter"
	Gauge   = "gauge"
)

// Label is one label pair of a sample.
type Label struct{ Name, Value string }

// Sample is one series of a family.
type Sample struct {
	Labels []Label
	Value  float64
}

// Family is a metric with its help text, type and samples.
type Family struct {
	Name, Help, Type string
	Samples          []Sample
}

// Text renders the families in the text exposition format.
func Text(fams []Family) []byte {
	var b bytes.Buffer
	help := strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	val := strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
	for _, f := range fams {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", f.Name, help.Replace(f.Help), f.Name, f.Type)
		for _, s := range f.Samples {
			b.WriteString(f.Name)
			if len(s.Labels) > 0 {
				b.WriteByte('{')
				for i, l := range s.Labels {
					if i > 0 {
						b.WriteByte(',')
					}
					fmt.Fprintf(&b, "%s=\"%s\"", l.Name, val.Replace(l.Value))
				}
				b.WriteByte('}')
			}
			b.WriteByte(' ')
			b.WriteString(strconv.FormatFloat(s.Value, 'f', -1, 64))
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// Parsed is exposition text read back.
type Parsed struct {
	Types   map[string]string              // family name -> type
	Samples map[string][]map[string]string // family name -> label sets, in order
	values  map[string]float64             // series key -> value
}

// Value returns the value of the series with exactly these labels.
func (p Parsed) Value(name string, labels map[string]string) (float64, bool) {
	v, ok := p.values[seriesKey(name, labels)]
	return v, ok
}

func seriesKey(name string, labels map[string]string) string {
	k := name
	for _, n := range slices.Sorted(maps.Keys(labels)) {
		k += "\x00" + n + "\x00" + labels[n]
	}
	return k
}

// Parse reads the subset of the text format Text writes, strictly:
// every family has one HELP and one TYPE line before its samples, its
// samples are contiguous, a counter's name ends in _total, and no
// series repeats. Timestamps are not accepted.
func Parse(text string) (Parsed, error) {
	p := Parsed{Types: map[string]string{}, Samples: map[string][]map[string]string{},
		values: map[string]float64{}}
	if text != "" && !strings.HasSuffix(text, "\n") {
		return p, errors.New("text does not end in a newline")
	}
	helped := map[string]bool{}
	done := map[string]bool{} // families whose samples are over
	cur := ""
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		fail := func(format string, a ...any) (Parsed, error) {
			return p, fmt.Errorf("line %d: %s: %q", i+1, fmt.Sprintf(format, a...), line)
		}
		if rest, ok := strings.CutPrefix(line, "# HELP "); ok {
			name, help, _ := strings.Cut(rest, " ")
			if !validName(name) || helped[name] {
				return fail("bad or repeated HELP")
			}
			if !validHelp(help) {
				return fail("bad escape in HELP")
			}
			if cur != "" {
				done[cur] = true
			}
			helped[name], cur = true, name
			continue
		}
		if rest, ok := strings.CutPrefix(line, "# TYPE "); ok {
			name, typ, _ := strings.Cut(rest, " ")
			if name != cur || p.Types[name] != "" || len(p.Samples[name]) > 0 {
				return fail("TYPE not right after its HELP")
			}
			if typ != Counter && typ != Gauge {
				return fail("type %q", typ)
			}
			if typ == Counter && !strings.HasSuffix(name, "_total") {
				return fail("counter name without _total")
			}
			p.Types[name] = typ
			continue
		}
		name, labels, value, err := parseSample(line)
		if err != nil {
			return fail("%v", err)
		}
		if name != cur || p.Types[name] == "" || done[name] {
			return fail("sample outside its family")
		}
		k := seriesKey(name, labels)
		if _, dup := p.values[k]; dup {
			return fail("repeated series")
		}
		if prev := p.Samples[name]; len(prev) > 0 && !slices.Equal(
			slices.Sorted(maps.Keys(prev[0])), slices.Sorted(maps.Keys(labels))) {
			return fail("label names differ within the family")
		}
		p.values[k] = value
		p.Samples[name] = append(p.Samples[name], labels)
	}
	for name := range helped {
		if p.Types[name] == "" {
			return p, fmt.Errorf("family %s has no TYPE", name)
		}
	}
	return p, nil
}

func parseSample(line string) (string, map[string]string, float64, error) {
	labels := map[string]string{}
	end := strings.IndexAny(line, "{ ")
	if end < 0 {
		return "", nil, 0, errors.New("no value")
	}
	name, rest := line[:end], line[end:]
	if !validName(name) {
		return "", nil, 0, errors.New("bad metric name")
	}
	if strings.HasPrefix(rest, "{") {
		rest = rest[1:]
		for !strings.HasPrefix(rest, "}") {
			eq := strings.Index(rest, "=\"")
			if eq < 0 || !validLabel(rest[:eq]) {
				return "", nil, 0, errors.New("bad label")
			}
			ln := rest[:eq]
			rest = rest[eq+2:]
			var v strings.Builder
			for {
				if rest == "" {
					return "", nil, 0, errors.New("unterminated label value")
				}
				c := rest[0]
				rest = rest[1:]
				if c == '"' {
					break
				}
				if c == '\\' {
					if rest == "" {
						return "", nil, 0, errors.New("unterminated escape")
					}
					switch rest[0] {
					case '\\', '"':
						v.WriteByte(rest[0])
					case 'n':
						v.WriteByte('\n')
					default:
						return "", nil, 0, errors.New("bad escape")
					}
					rest = rest[1:]
					continue
				}
				v.WriteByte(c)
			}
			if _, dup := labels[ln]; dup {
				return "", nil, 0, errors.New("repeated label")
			}
			labels[ln] = v.String()
			if strings.HasPrefix(rest, ",") {
				rest = rest[1:]
			} else if !strings.HasPrefix(rest, "}") {
				return "", nil, 0, errors.New("bad label list")
			}
		}
		rest = rest[1:]
	}
	vs, ok := strings.CutPrefix(rest, " ")
	if !ok || strings.Contains(vs, " ") {
		return "", nil, 0, errors.New("bad value")
	}
	v, err := strconv.ParseFloat(vs, 64)
	if err != nil {
		return "", nil, 0, errors.New("bad value")
	}
	return name, labels, v, nil
}

func validName(s string) bool {
	for i, c := range s {
		if !(c == '_' || c == ':' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return s != ""
}

func validLabel(s string) bool {
	return validName(s) && !strings.Contains(s, ":") && !strings.HasPrefix(s, "__")
}

// validHelp accepts only the escapes Text writes in HELP.
func validHelp(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			continue
		}
		if i+1 == len(s) || (s[i+1] != '\\' && s[i+1] != 'n') {
			return false
		}
		i++
	}
	return true
}
