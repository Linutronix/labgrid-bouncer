// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package rule

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/picture"
)

func testPicture() picture.Picture {
	return picture.Picture{
		Complete: true,
		Places: map[string]picture.Place{
			"board-01": {
				Name:      "board-01",
				Holder:    "laptop/alice",
				Allowed:   []string{"laptop/bob"},
				Resources: []string{"rack-01/b1/NetworkSerialPort/NetworkSerialPort"},
			},
			"board-02": {Name: "board-02"},
			"other": {
				Name:      "other",
				Holder:    "laptop/carol",
				Resources: []string{"rack-02/x/NetworkSerialPort/NetworkSerialPort"},
			},
		},
		Resources: map[string]picture.Resource{
			"rack-01/b1/NetworkSerialPort": {Exporter: "rack-01", Group: "b1", Name: "NetworkSerialPort", Proxy: "rack-01"},
			"rack-01/b2/NetworkSerialPort": {Exporter: "rack-01", Group: "b2", Name: "NetworkSerialPort", Proxy: "rack-01"},
			"rack-02/x/NetworkSerialPort":  {Exporter: "rack-02", Group: "x", Name: "NetworkSerialPort", Proxy: "rack-02"},
		},
	}
}

func TestDecide(t *testing.T) {
	tests := []struct {
		name     string
		names    []string
		mutate   func(p *picture.Picture, c *Config)
		honour   bool
		allow    bool
		contains string
		soon     bool
	}{
		{name: "holder user part", names: []string{"alice"}, honour: true, allow: true},
		{name: "holder whole entry", names: []string{"laptop/alice"}, honour: true, allow: true},
		{name: "other host entry", names: []string{"desk/alice"}, honour: true, contains: "holds no place", soon: true},
		{name: "allowed honoured", names: []string{"bob"}, honour: true, allow: true},
		{name: "allowed ignored", names: []string{"bob"}, honour: false, contains: "holds no place", soon: true},
		{name: "holds place elsewhere only", names: []string{"carol"}, honour: true, contains: "holds no place", soon: true},
		{
			name: "incomplete picture", names: []string{"alice"}, honour: true,
			mutate:   func(p *picture.Picture, _ *Config) { p.Complete = false },
			contains: "no current picture",
		},
		{
			name: "holder without host", names: []string{"alice"}, honour: true, allow: true,
			mutate: func(p *picture.Picture, _ *Config) { setHolder(p, "board-01", "alice") },
		},
		{
			name: "holder with deep path", names: []string{"alice"}, honour: true, allow: true,
			mutate: func(p *picture.Picture, _ *Config) { setHolder(p, "board-01", "a/b/alice") },
		},
		{
			name: "empty name never matches", names: []string{""}, honour: true,
			mutate:   func(p *picture.Picture, _ *Config) { setHolder(p, "board-01", "laptop/") },
			contains: "holds no place", soon: true,
		},
		{
			name: "exporter override excludes", names: []string{"alice"}, honour: true,
			mutate:   func(_ *picture.Picture, c *Config) { c.Exporters = []string{"rack-02"} },
			contains: "holds no place", soon: true,
		},
		{
			name: "exporter override includes", names: []string{"carol"}, honour: true, allow: true,
			mutate: func(_ *picture.Picture, c *Config) { c.Exporters = []string{"rack-02"} },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := testPicture()
			c := Config{Host: "rack-01", HonourAllowed: tc.honour}
			if tc.mutate != nil {
				tc.mutate(&p, &c)
			}
			d := Decide(tc.names, p, c)
			if d.Allow != tc.allow {
				t.Fatalf("Allow = %v, want %v (%s)", d.Allow, tc.allow, d.Reason)
			}
			if !strings.Contains(d.Reason, tc.contains) {
				t.Errorf("Reason %q does not contain %q", d.Reason, tc.contains)
			}
			if d.Soon != tc.soon {
				t.Errorf("Soon = %v, want %v", d.Soon, tc.soon)
			}
			if d.Allow && len(d.Places) == 0 {
				t.Errorf("allow without Places")
			}
		})
	}
}

func setHolder(p *picture.Picture, place, holder string) {
	pl := p.Places[place]
	pl.Holder = holder
	p.Places[place] = pl
}

func TestDecidePlacesSortedAndNamed(t *testing.T) {
	p := testPicture()
	p.Places["board-02"] = picture.Place{
		Name:      "board-02",
		Holder:    "laptop/alice",
		Resources: []string{"rack-01/b2/NetworkSerialPort/NetworkSerialPort"},
	}
	d := Decide([]string{"alice"}, p, Config{Host: "rack-01"})
	if !d.Allow || !reflect.DeepEqual(d.Places, []string{"board-01", "board-02"}) {
		t.Fatalf("decision = %+v", d)
	}
	for _, n := range d.Places {
		if !strings.Contains(d.Reason, n) {
			t.Errorf("Reason %q does not name %s", d.Reason, n)
		}
	}
}

func TestDecideDoesNotModifyPicture(t *testing.T) {
	p := testPicture()
	want := testPicture()
	Decide([]string{"alice", "bob"}, p, Config{Host: "rack-01", HonourAllowed: true})
	Decide([]string{"zed"}, p, Config{Host: "rack-01"})
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("picture modified: %+v", p)
	}
}

func TestHostExporters(t *testing.T) {
	p := testPicture()
	got := HostExporters(p, Config{Host: "rack-01"})
	if !reflect.DeepEqual(got, map[string]bool{"rack-01": true}) {
		t.Errorf("discovery = %v", got)
	}

	p.Resources["rack-03/y/NetworkSerialPort"] = picture.Resource{Exporter: "rack-03", Proxy: "RACK-01."}
	got = HostExporters(p, Config{Host: "rack-01"})
	if !reflect.DeepEqual(got, map[string]bool{"rack-01": true, "rack-03": true}) {
		t.Errorf("case and trailing dot = %v", got)
	}

	got = HostExporters(p, Config{Host: "rack-01", Exporters: []string{"rack-09"}})
	if !reflect.DeepEqual(got, map[string]bool{"rack-09": true}) {
		t.Errorf("override = %v", got)
	}
}

func TestUserPart(t *testing.T) {
	for in, want := range map[string]string{
		"laptop/alice": "alice",
		"alice":        "alice",
		"a/b/alice":    "alice",
		"laptop/":      "",
		"":             "",
	} {
		if got := UserPart(in); got != want {
			t.Errorf("UserPart(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEmptyHostMatchesNothing(t *testing.T) {
	for _, host := range []string{"", "."} {
		p := testPicture()
		p.Resources["rack-04/z/NetworkSerialPort"] = picture.Resource{Exporter: "rack-04", Proxy: ""}
		p.Places["local"] = picture.Place{
			Name:      "local",
			Holder:    "laptop/alice",
			Resources: []string{"rack-04/z/NetworkSerialPort/NetworkSerialPort"},
		}
		p.Places["board-01"] = picture.Place{Name: "board-01"}
		c := Config{Host: host, HonourAllowed: true}
		if got := HostExporters(p, c); len(got) != 0 {
			t.Errorf("host %q: exporters = %v, want empty", host, got)
		}
		d := Decide([]string{"alice"}, p, c)
		if d.Allow || !strings.Contains(d.Reason, "holds no place") {
			t.Errorf("host %q: decision = %+v", host, d)
		}
	}
}

func TestEmptyExporterNameMatchesNothing(t *testing.T) {
	p := testPicture()
	p.Resources["//x"] = picture.Resource{Exporter: "", Proxy: "rack-01"}
	p.Places["odd"] = picture.Place{
		Name:      "odd",
		Holder:    "laptop/alice",
		Resources: []string{"/x/Cls/n"},
	}
	p.Places["board-01"] = picture.Place{Name: "board-01"}
	for _, c := range []Config{
		{Host: "rack-01"},
		{Host: "rack-01", Exporters: []string{""}},
	} {
		if HostExporters(p, c)[""] {
			t.Errorf("%+v: set contains empty name", c)
		}
		d := Decide([]string{"alice"}, p, c)
		if d.Allow {
			t.Errorf("%+v: allowed via place %v", c, d.Places)
		}
	}
}

func TestExporterPrefixCollision(t *testing.T) {
	p := testPicture()
	p.Places["board-01"] = picture.Place{
		Name:      "board-01",
		Holder:    "laptop/alice",
		Resources: []string{"rack-01/b1/NetworkSerialPort/NetworkSerialPort"},
	}
	d := Decide([]string{"alice"}, p, Config{Host: "rack-01", Exporters: []string{"rack-0"}})
	if d.Allow {
		t.Fatalf("rack-01 place counted for exporter rack-0: %+v", d)
	}
}

func TestAllowedEntries(t *testing.T) {
	c := Config{Host: "rack-01", HonourAllowed: true}
	if d := Decide([]string{"laptop/bob"}, testPicture(), c); !d.Allow {
		t.Errorf("whole allowed entry denied: %+v", d)
	}
	p := testPicture()
	pl := p.Places["other"]
	pl.Allowed = []string{"laptop/carol"}
	p.Places["other"] = pl
	d := Decide([]string{"carol"}, p, c)
	if d.Allow || !strings.Contains(d.Reason, "holds no place") {
		t.Errorf("allowed on another host's place: %+v", d)
	}
}

func TestDecideNoNames(t *testing.T) {
	d := Decide(nil, testPicture(), Config{Host: "rack-01", HonourAllowed: true})
	if d.Allow || !strings.Contains(d.Reason, "holds no place") {
		t.Errorf("decision = %+v", d)
	}
}

func TestAllowedEntryNeedsHolder(t *testing.T) {
	p := testPicture()
	pl := p.Places["board-01"]
	pl.Holder = ""
	p.Places["board-01"] = pl
	d := Decide([]string{"bob"}, p, Config{Host: "rack-01", HonourAllowed: true})
	if d.Allow || !strings.Contains(d.Reason, "holds no place") {
		t.Fatalf("decision = %+v", d)
	}
}

// Matched is the name that matched a holder or an allowed entry: the
// person, also when the certificate names a role first.
func TestDecideMatched(t *testing.T) {
	for _, tc := range []struct {
		names []string
		want  string
	}{
		{[]string{"lab-users", "alice"}, "alice"},
		{[]string{"ci", "laptop/bob"}, "laptop/bob"},
		{[]string{"bob", "alice"}, "bob"},
		{[]string{"dave"}, ""},
	} {
		d := Decide(tc.names, testPicture(), Config{Host: "rack-01", HonourAllowed: true})
		if d.Matched != tc.want {
			t.Errorf("%v: matched %q, want %q (%+v)", tc.names, d.Matched, tc.want, d)
		}
	}
}
