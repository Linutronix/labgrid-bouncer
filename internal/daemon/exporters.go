// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Linutronix/labgrid-bouncer/internal/picture"
	"github.com/Linutronix/labgrid-bouncer/internal/rule"
	"github.com/Linutronix/labgrid-bouncer/internal/statefile"
)

// ExportersFileName is the exporter memory's name in the state
// directory.
const ExportersFileName = "exporters.json"

// maxExporters bounds the exporters remembered by discovery. Beyond it
// a new exporter still counts while connected; only its absence is
// not bridged.
const maxExporters = 256

// exportersFile is the on-disk form of the exporter memory.
type exportersFile struct {
	Host      string           `json:"host"`
	Exporters []exporterRecord `json:"exporters"`
}

type exporterRecord struct {
	Name        string    `json:"name"`
	AbsentSince time.Time `json:"absent_since,omitzero"`
}

// discovering reports whether this host's exporters are discovered
// rather than listed.
func (d *Daemon) discovering() bool { return len(d.Cfg.Exporters) == 0 }

func hostKey(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }

// validExporterName rejects names that cannot be an exporter's: a "/"
// would split a resource path elsewhere.
func validExporterName(n string) bool {
	if n == "" || len(n) > 255 || strings.Contains(n, "/") {
		return false
	}
	for _, r := range n {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

// LoadExporters reads the exporter memory from ExportersFile. A
// missing, unreadable or invalid file, or one written for another
// host, gives an empty memory; with an exporters list only listed
// names are kept. It needs the host's name: call it once that is
// known, before the follower's first picture.
func (d *Daemon) LoadExporters() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.exporters = map[string]time.Time{}
	d.expired = map[string]bool{}
	if d.ExportersFile == "" {
		return
	}
	d.exportersW = statefile.New(d.ExportersFile, d.marshalExporters,
		statefile.Replacer(".exporters-*.tmp", d.log()), d.log())
	b, err := os.ReadFile(d.ExportersFile)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			d.log().Warn("cannot read exporter memory", "path", d.ExportersFile, "err", err)
		}
		return
	}
	var f exportersFile
	if err := json.Unmarshal(b, &f); err != nil {
		d.log().Warn("ignoring corrupt exporter memory", "path", d.ExportersFile, "err", err)
		return
	}
	if hostKey(f.Host) != hostKey(d.host()) {
		d.log().Info("ignoring exporter memory of another host", "path", d.ExportersFile, "host", f.Host)
		return
	}
	now := d.now()
	for _, e := range f.Exporters {
		switch {
		case !validExporterName(e.Name):
			d.log().Warn("ignoring invalid name in exporter memory", "name", e.Name)
			continue
		case !d.discovering() && !slices.Contains(d.Cfg.Exporters, e.Name):
			continue
		case len(d.exporters) >= maxExporters:
			continue
		}
		since := e.AbsentSince
		if since.After(now) {
			since = now // a clock step must not lengthen the grace
		}
		d.exporters[e.Name] = since
	}
}

func (d *Daemon) marshalExporters() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f := exportersFile{Host: d.host(), Exporters: []exporterRecord{}}
	for _, n := range slices.Sorted(maps.Keys(d.exporters)) {
		f.Exporters = append(f.Exporters, exporterRecord{Name: n, AbsentSince: d.exporters[n]})
	}
	return json.Marshal(f)
}

// FlushState waits up to timeout for the daemon's state files.
func (d *Daemon) FlushState(timeout time.Duration) bool {
	ok := d.Table.Flush(timeout)
	d.mu.Lock()
	w := d.exportersW
	d.mu.Unlock()
	if w != nil {
		ok = w.Flush(timeout) && ok
	}
	return ok
}

// exporterNames lists the exporters in memory. d.mu must not be held.
func (d *Daemon) exporterNames() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Sorted(maps.Keys(d.exporters))
}

// noteExporters brings the exporter memory up to a complete picture.
// An exporter of this host that was connected and is now absent is
// uncertainty, not a release: its places keep counting for the
// coordinator grace. d.mu must be held.
func (d *Daemon) noteExporters(snap picture.Picture, now time.Time) {
	if !snap.Complete {
		return
	}
	if d.exporters == nil {
		d.exporters = map[string]time.Time{}
		d.expired = map[string]bool{}
	}
	cfg := d.ruleCfg(now)
	connected := rule.Connected(snap, cfg)
	changed := false
	if d.discovering() {
		for _, e := range slices.Sorted(maps.Keys(connected)) {
			if _, ok := d.exporters[e]; !ok && validExporterName(e) && len(d.exporters) < maxExporters {
				d.exporters[e] = time.Time{}
				changed = true
			}
		}
	} else {
		for _, e := range d.Cfg.Exporters {
			if _, ok := d.exporters[e]; !ok {
				d.exporters[e] = time.Time{}
				changed = true
			}
		}
	}
	grace := d.Cfg.CoordinatorGrace.Duration
	for _, e := range slices.Sorted(maps.Keys(d.exporters)) {
		since := d.exporters[e]
		switch {
		case connected[e]:
			if !since.IsZero() {
				d.log().Info("exporter connected again", "exporter", e,
					"absent_for", now.Sub(since).Round(time.Second).String())
				d.exporters[e] = time.Time{}
				delete(d.expired, e)
				changed = true
			}
		case d.discovering() && servesElsewhere(snap, e):
			d.log().Info("exporter now serves another host, forgotten", "exporter", e)
			delete(d.exporters, e)
			delete(d.expired, e)
			changed = true
		case since.IsZero():
			d.log().Warn("exporter not connected; holders of its places keep their sessions "+
				"for coordinator_grace unless the coordinator reports a release",
				"exporter", e, "coordinator_grace", grace.String())
			d.exporters[e] = now
			changed = true
		case now.Sub(since) >= grace && d.discovering():
			d.log().Warn("exporter not connected for longer than coordinator_grace, forgotten: "+
				"its places no longer count", "exporter", e)
			delete(d.exporters, e)
			changed = true
		case now.Sub(since) >= grace && !d.expired[e]:
			d.log().Warn("exporter not connected for longer than coordinator_grace: "+
				"its places no longer count until it returns", "exporter", e)
			d.expired[e] = true
		}
	}
	if changed && d.exportersW != nil {
		d.exportersW.Changed()
	}
}

// servesElsewhere reports whether exporter e has resources in the
// picture: then it is connected and names another host.
func servesElsewhere(snap picture.Picture, e string) bool {
	for _, r := range snap.Resources {
		if r.Exporter == e {
			return true
		}
	}
	return false
}

// absentLeft returns how long each absent exporter's places still
// count. d.mu must be held.
func (d *Daemon) absentLeft(now time.Time) map[string]time.Duration {
	out := map[string]time.Duration{}
	for e, since := range d.exporters {
		if since.IsZero() {
			continue
		}
		if left := d.Cfg.CoordinatorGrace.Duration - now.Sub(since); left > 0 {
			out[e] = left
		}
	}
	return out
}
