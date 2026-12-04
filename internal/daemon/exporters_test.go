// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/observe"
	"github.com/Linutronix/labgrid-bouncer/internal/picture"
	"github.com/Linutronix/labgrid-bouncer/internal/sessions"
)

const grace = 15 * time.Second

// exporterModes runs f with exporter discovery and with the exporters
// list.
func exporterModes(t *testing.T, f func(t *testing.T, d *Daemon, fp *fakeProcs, ck *clock)) {
	for name, list := range map[string][]string{"discovery": nil, "list": {"rack-01"}} {
		t.Run(name, func(t *testing.T) {
			d, fp, ck := newDaemon(t)
			d.Cfg.Exporters = list
			d.Cfg.CoordinatorGrace = config.Duration{Duration: grace}
			lb := &logBuf{}
			d.Log = slogTo(lb)
			f(t, d, fp, ck)
		})
	}
}

// dropRack01 removes rack-01's resources, as the coordinator does when
// the exporter disconnects; places keep their acquired resources.
func dropRack01(d *Daemon) {
	d.Store.Apply(func(p *picture.Picture) {
		for k, r := range p.Resources {
			if r.Exporter == "rack-01" {
				delete(p.Resources, k)
			}
		}
	})
}

func returnRack01(d *Daemon) {
	d.Store.Apply(func(p *picture.Picture) { p.Resources["rack-01/g/r"] = rack01 })
}

func admitAlice(t *testing.T, d *Daemon) {
	t.Helper()
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("alice: %+v", r)
	}
	d.reapOnce()
}

func TestExporterRestartKeepsSessions(t *testing.T) {
	exporterModes(t, func(t *testing.T, d *Daemon, fp *fakeProcs, ck *clock) {
		admitAlice(t, d)
		dropRack01(d)
		d.reapOnce()
		ck.Advance(10 * time.Second)
		d.reapOnce()
		if got := fp.signalled(); len(got) != 0 {
			t.Fatalf("signalled %v while the exporter is away", got)
		}
		dec, _ := d.decideAndRecord(Request{Names: []string{"alice"}, PID: 1000, Start: 77})
		if !dec.Allow || !reflect.DeepEqual(dec.Absent, []string{"rack-01"}) {
			t.Fatalf("holder's login during the absence: %+v", dec)
		}
		if dec, _ := d.decideAndRecord(Request{Names: []string{"bob"}, PID: 1001, Start: 78}); dec.Allow {
			t.Fatalf("non-holder admitted during the absence: %+v", dec)
		}
		returnRack01(d)
		ck.Advance(10 * time.Second) // past the grace counted from the drop
		d.reapOnce()
		if got := fp.signalled(); len(got) != 0 {
			t.Fatalf("signalled %v after the exporter returned", got)
		}
		dec, _ = d.decideAndRecord(Request{Names: []string{"alice"}, PID: 1000, Start: 77})
		if !dec.Allow || dec.Absent != nil {
			t.Fatalf("after the return: %+v", dec)
		}
	})
}

func TestExporterAbsenceGraceExpires(t *testing.T) {
	exporterModes(t, func(t *testing.T, d *Daemon, fp *fakeProcs, ck *clock) {
		admitAlice(t, d)
		dropRack01(d)
		d.reapOnce()
		ck.Advance(grace - time.Second)
		d.reapOnce()
		if got := fp.signalled(); len(got) != 0 {
			t.Fatalf("signalled %v inside the grace", got)
		}
		ck.Advance(2 * time.Second)
		d.reapOnce()
		if got := fp.signalled(); !reflect.DeepEqual(got, []int{1000}) {
			t.Fatalf("signalled %v after the grace, want 1000", got)
		}
		if dec, _ := d.decideAndRecord(Request{Names: []string{"alice"}, PID: 1001, Start: 78}); dec.Allow {
			t.Fatalf("holder admitted after the grace: %+v", dec)
		}
	})
}

func TestReleaseDuringExporterAbsenceEndsAtOnce(t *testing.T) {
	exporterModes(t, func(t *testing.T, d *Daemon, fp *fakeProcs, ck *clock) {
		admitAlice(t, d)
		dropRack01(d)
		d.reapOnce()
		ck.Advance(time.Second)
		// labgrid publishes the released place with no holder and no
		// acquired resources.
		setPlaces(d, picture.Place{Name: "board-01", Resources: []string{}})
		d.reapOnce()
		if got := fp.signalled(); !reflect.DeepEqual(got, []int{1000}) {
			t.Fatalf("signalled %v after the release, want 1000", got)
		}
	})
}

func TestDaemonRestartDuringExporterAbsence(t *testing.T) {
	exporterModes(t, func(t *testing.T, d *Daemon, fp *fakeProcs, ck *clock) {
		dir := t.TempDir()
		d.ExportersFile = filepath.Join(dir, "exporters.json")
		d.Table = sessions.Open(filepath.Join(dir, "s.json"), nil)
		d.LoadExporters()
		admitAlice(t, d)
		dropRack01(d)
		d.reapOnce()
		d.FlushState(5 * time.Second)

		ck.Advance(10 * time.Second)
		e := &Daemon{Cfg: d.Cfg, Store: picture.NewStore(), Procs: fp, Now: d.Now,
			Table: sessions.Open(filepath.Join(dir, "s.json"), nil), ExportersFile: d.ExportersFile}
		t.Cleanup(func() { e.FlushState(5 * time.Second) })
		e.LoadExporters()
		setPlaces(e, board("board-01", "laptop/alice"))
		e.reapOnce()
		if got := fp.signalled(); len(got) != 0 {
			t.Fatalf("signalled %v: the restart forgot the exporter", got)
		}
		if dec, _ := e.decideAndRecord(Request{Names: []string{"alice"}, PID: 1000, Start: 77}); !dec.Allow {
			t.Fatalf("holder refused after the restart: %+v", dec)
		}
		// The grace runs from the drop, not from the restart.
		ck.Advance(6 * time.Second)
		e.reapOnce()
		if got := fp.signalled(); !reflect.DeepEqual(got, []int{1000}) {
			t.Fatalf("signalled %v, want 1000 once the grace from the drop ran out", got)
		}
	})
}

func TestUnknownExporterAbsentIsNotRemembered(t *testing.T) {
	d, fp, _ := newDaemon(t)
	d.Cfg.Exporters = nil
	d.Cfg.CoordinatorGrace = config.Duration{Duration: grace}
	// The daemon never saw rack-01 connected: nothing to be uncertain
	// about.
	dropRack01(d)
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	d.reapOnce()
	if got := fp.signalled(); !reflect.DeepEqual(got, []int{1000}) {
		t.Fatalf("signalled %v, want 1000", got)
	}
}

func TestExporterMovedToAnotherHostIsForgotten(t *testing.T) {
	d, fp, _ := newDaemon(t)
	d.Cfg.Exporters = nil
	d.Cfg.CoordinatorGrace = config.Duration{Duration: grace}
	admitAlice(t, d)
	d.Store.Apply(func(p *picture.Picture) {
		r := rack01
		r.Proxy = "rack-02.example"
		p.Resources["rack-01/g/r"] = r
	})
	d.reapOnce()
	if got := fp.signalled(); !reflect.DeepEqual(got, []int{1000}) {
		t.Fatalf("signalled %v, want 1000: the exporter serves another host now", got)
	}
}

func TestExporterAbsenceInStatusAndLog(t *testing.T) {
	exporterModes(t, func(t *testing.T, d *Daemon, _ *fakeProcs, ck *clock) {
		lb := &logBuf{}
		d.Log = slogTo(lb)
		admitAlice(t, d)
		dropRack01(d)
		d.reapOnce()
		ck.Advance(5 * time.Second)
		d.reapOnce()
		st := d.status("")
		if len(st.Absent) != 1 || st.Absent[0].Name != "rack-01" || st.Absent[0].For != "5s" ||
			st.Absent[0].CountsFor != "10s" {
			t.Fatalf("absent = %+v", st.Absent)
		}
		if len(st.Sessions) != 1 || !reflect.DeepEqual(st.Sessions[0].ExporterAbsent, []string{"rack-01"}) ||
			st.Sessions[0].EndsIn != "10s" {
			t.Fatalf("sessions = %+v", st.Sessions)
		}
		if len(st.Places) != 1 {
			t.Fatalf("places = %+v, want board-01 listed during the absence", st.Places)
		}
		returnRack01(d)
		d.reapOnce()
		if st := d.status(""); len(st.Absent) != 0 || st.Sessions[0].ExporterAbsent != nil {
			t.Fatalf("after the return: %+v", st)
		}
		out := lb.String()
		if n := strings.Count(out, "exporter not connected"); n != 1 {
			t.Fatalf("%d absence lines in\n%s", n, out)
		}
		if n := strings.Count(out, "exporter connected again"); n != 1 {
			t.Fatalf("%d return lines in\n%s", n, out)
		}
	})
}

func TestObserveJournalsEndOnlyAfterExporterGrace(t *testing.T) {
	d, _, ck := newDaemon(t)
	d.Cfg.Exporters = nil
	d.Cfg.CoordinatorGrace = config.Duration{Duration: grace}
	path, _ := observing(t, d)
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	d.reapOnce()
	dropRack01(d)
	d.reapOnce()
	ck.Advance(grace - time.Second)
	d.reapOnce()
	ends := func() []observe.Entry {
		var out []observe.Entry
		for _, e := range journal(t, path) {
			if e.Event == "end" {
				out = append(out, e)
			}
		}
		return out
	}
	if es := ends(); len(es) != 0 {
		t.Fatalf("would-end journalled inside the grace: %+v", es)
	}
	ck.Advance(2 * time.Second)
	d.reapOnce()
	if es := ends(); len(es) != 1 || es[0].PID != 1000 {
		t.Fatalf("end entries = %+v", es)
	}
}

func TestExporterMemoryLoadValidates(t *testing.T) {
	d, _, ck := newDaemon(t)
	d.Cfg.Exporters = nil
	d.Cfg.CoordinatorGrace = config.Duration{Duration: grace}
	d.ExportersFile = filepath.Join(t.TempDir(), "exporters.json")
	future := ck.Now().Add(time.Hour).Format(time.RFC3339)
	body := `{"host":"rack-01.example","exporters":[` +
		`{"name":"rack-01","absent_since":"` + future + `"},` +
		`{"name":""},{"name":"a/b"},{"name":"bad\nname"}]}`
	if err := os.WriteFile(d.ExportersFile, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	d.LoadExporters()
	if got := d.exporterNames(); !reflect.DeepEqual(got, []string{"rack-01"}) {
		t.Fatalf("loaded %v", got)
	}
	// A time in the future is read as now: it cannot lengthen the grace.
	if since := d.exporters["rack-01"]; !since.Equal(ck.Now()) {
		t.Fatalf("absent since %v, want %v", since, ck.Now())
	}

	other := `{"host":"rack-02.example","exporters":[{"name":"rack-02"}]}`
	if err := os.WriteFile(d.ExportersFile, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	d.LoadExporters()
	if got := d.exporterNames(); len(got) != 0 {
		t.Fatalf("another host's memory loaded: %v", got)
	}
}

func slogTo(w io.Writer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }

// An absence remembered from before a restart whose grace has run out
// by then ends the session at the first pass: no fresh grace.
func TestDaemonRestartAfterExporterGraceEndsAtOnce(t *testing.T) {
	exporterModes(t, func(t *testing.T, d *Daemon, fp *fakeProcs, ck *clock) {
		dir := t.TempDir()
		d.ExportersFile = filepath.Join(dir, "exporters.json")
		d.Table = sessions.Open(filepath.Join(dir, "s.json"), nil)
		d.LoadExporters()
		admitAlice(t, d)
		dropRack01(d)
		d.reapOnce()
		d.FlushState(5 * time.Second)

		ck.Advance(grace + time.Second)
		e := &Daemon{Cfg: d.Cfg, Store: picture.NewStore(), Procs: fp, Now: d.Now,
			Table: sessions.Open(filepath.Join(dir, "s.json"), nil), ExportersFile: d.ExportersFile}
		t.Cleanup(func() { e.FlushState(5 * time.Second) })
		e.LoadExporters()
		setPlaces(e, board("board-01", "laptop/alice"))
		e.reapOnce()
		if got := fp.signalled(); !reflect.DeepEqual(got, []int{1000}) {
			t.Fatalf("signalled %v, want 1000 at the first pass", got)
		}
	})
}
