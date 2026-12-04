// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"strings"
	"testing"
)

func TestWriteAndParse(t *testing.T) {
	fams := []Family{
		{Name: "lb_info", Help: "Build.\nSecond line \\ end.", Type: Gauge,
			Samples: []Sample{{Labels: []Label{{"version", `v1 "x"` + "\n\\"}}, Value: 1}}},
		{Name: "lb_checks_total", Help: "Checks.", Type: Counter, Samples: []Sample{
			{Labels: []Label{{"outcome", "allowed"}, {"reason", "holds_place"}}, Value: 3},
			{Labels: []Label{{"outcome", "denied"}, {"reason", "no_place"}}, Value: 0},
		}},
		{Name: "lb_time_seconds", Help: "Time.", Type: Gauge,
			Samples: []Sample{{Value: 1767225600.5}}},
	}
	text := string(Text(fams))
	if !strings.Contains(text, "# HELP lb_info Build.\\nSecond line \\\\ end.\n# TYPE lb_info gauge\n") {
		t.Errorf("help or type line missing:\n%s", text)
	}
	if !strings.Contains(text, "lb_time_seconds 1767225600.5\n") {
		t.Errorf("float value:\n%s", text)
	}
	got, err := Parse(text)
	if err != nil {
		t.Fatalf("Parse: %v\n%s", err, text)
	}
	if got.Types["lb_checks_total"] != Counter || got.Types["lb_info"] != Gauge {
		t.Errorf("types = %v", got.Types)
	}
	if v, ok := got.Value("lb_info", map[string]string{"version": `v1 "x"` + "\n\\"}); !ok || v != 1 {
		t.Errorf("escaped label: %v %v", v, ok)
	}
	if v, ok := got.Value("lb_checks_total", map[string]string{"outcome": "allowed", "reason": "holds_place"}); !ok || v != 3 {
		t.Errorf("counter: %v %v", v, ok)
	}
	if _, ok := got.Value("lb_checks_total", map[string]string{"outcome": "allowed"}); ok {
		t.Error("a partial label set matched")
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"no help":        "# TYPE a gauge\na 1\n",
		"no type":        "# HELP a x\na 1\n",
		"bad type":       "# HELP a x\n# TYPE a summary\na 1\n",
		"bad value":      "# HELP a x\n# TYPE a gauge\na one\n",
		"bad name":       "# HELP 1a x\n# TYPE 1a gauge\n1a 1\n",
		"duplicate":      "# HELP a x\n# TYPE a gauge\na 1\na 2\n",
		"dup labels":     "# HELP a x\n# TYPE a gauge\na{l=\"1\"} 1\na{l=\"1\"} 2\n",
		"unquoted label": "# HELP a x\n# TYPE a gauge\na{l=1} 1\n",
		"open brace":     "# HELP a x\n# TYPE a gauge\na{l=\"1\" 1\n",
		"bad escape":     "# HELP a x\n# TYPE a gauge\na{l=\"\\t\"} 1\n",
		"counter name":   "# HELP a x\n# TYPE a counter\na 1\n",
		"no newline":     "# HELP a x\n# TYPE a gauge\na 1",
		"help twice":     "# HELP a x\n# HELP a x\n# TYPE a gauge\na 1\n",
		"split family":   "# HELP a x\n# TYPE a gauge\na 1\n# HELP b x\n# TYPE b gauge\nb 1\na{l=\"2\"} 1\n",
		"type after":     "# HELP a x\na 1\n# TYPE a gauge\n",
		"label name":     "# HELP a x\n# TYPE a gauge\na{1l=\"x\"} 1\n",
		"help escape":    "# HELP a x\\t\n# TYPE a gauge\na 1\n",
		"reserved label": "# HELP a x\n# TYPE a gauge\na{__l=\"x\"} 1\n",
		"label sets":     "# HELP a x\n# TYPE a gauge\na{l=\"x\"} 1\na{m=\"x\"} 1\n",
	}
	for name, text := range cases {
		if _, err := Parse(text); err == nil {
			t.Errorf("%s: accepted:\n%s", name, text)
		}
	}
}
