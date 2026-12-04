// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package rule

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/picture"
)

// dropExporter removes an exporter's resources from the picture, as the
// coordinator does when the exporter disconnects; places keep their
// acquired resources (labgrid marks them orphaned).
func dropExporter(p *picture.Picture, name string) {
	for k, r := range p.Resources {
		if r.Exporter == name {
			delete(p.Resources, k)
		}
	}
}

func TestAbsentExporterStillCounts(t *testing.T) {
	for _, c := range []Config{
		{Host: "rack-01", HonourAllowed: true},
		{Host: "rack-01", Exporters: []string{"rack-01"}, HonourAllowed: true},
	} {
		p := testPicture()
		dropExporter(&p, "rack-01")
		if d := Decide([]string{"alice"}, p, c); d.Allow {
			t.Errorf("exporters %v: admitted without the exporter counted: %+v", c.Exporters, d)
		}
		c.Absent = map[string]bool{"rack-01": true}
		d := Decide([]string{"alice"}, p, c)
		if !d.Allow || !reflect.DeepEqual(d.Absent, []string{"rack-01"}) ||
			!strings.Contains(d.Reason, "rack-01 not connected") {
			t.Errorf("exporters %v: decision = %+v", c.Exporters, d)
		}
		if d := Decide([]string{"carol"}, p, c); d.Allow {
			t.Errorf("exporters %v: non-holder admitted: %+v", c.Exporters, d)
		}
	}
}

func TestReleaseDuringAbsenceIsARelease(t *testing.T) {
	p := testPicture()
	dropExporter(&p, "rack-01")
	// labgrid publishes a released place with no holder and no
	// acquired resources, orphaned ones included.
	p.Places["board-01"] = picture.Place{Name: "board-01"}
	c := Config{Host: "rack-01", HonourAllowed: true, Absent: map[string]bool{"rack-01": true}}
	if d := Decide([]string{"alice"}, p, c); d.Allow {
		t.Fatalf("released place still admits: %+v", d)
	}
	p.Places["board-01"] = picture.Place{Name: "board-01", Holder: "laptop/bob"}
	if d := Decide([]string{"alice"}, p, c); d.Allow {
		t.Fatalf("place acquired by another still admits: %+v", d)
	}
}

func TestConnectedPlaceNeedsNoAbsentExporter(t *testing.T) {
	p := testPicture()
	p.Places["board-02"] = picture.Place{Name: "board-02", Holder: "laptop/alice",
		Resources: []string{"rack-03/g/Cls/r"}}
	c := Config{Host: "rack-01", HonourAllowed: true, Absent: map[string]bool{"rack-03": true}}
	d := Decide([]string{"alice"}, p, c)
	if !d.Allow || d.Absent != nil {
		t.Fatalf("decision = %+v, want allow without absent exporters", d)
	}
}

func TestConnected(t *testing.T) {
	p := testPicture()
	got := Connected(p, Config{Host: "rack-01"})
	if want := []string{"rack-01"}; !reflect.DeepEqual(slices.Sorted(maps.Keys(got)), want) {
		t.Fatalf("discovery: %v", got)
	}
	got = Connected(p, Config{Exporters: []string{"rack-01", "rack-09"}})
	if want := []string{"rack-01"}; !reflect.DeepEqual(slices.Sorted(maps.Keys(got)), want) {
		t.Fatalf("list: %v", got)
	}
	dropExporter(&p, "rack-01")
	if got := Connected(p, Config{Exporters: []string{"rack-01"}}); len(got) != 0 {
		t.Fatalf("list after the exporter dropped: %v", got)
	}
}
