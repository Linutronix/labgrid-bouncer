// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package rule decides whether a person may log in to an exporter host.
// It is a pure function of the picture and its inputs.
package rule

import (
	"maps"
	"slices"
	"strings"

	"github.com/Linutronix/labgrid-bouncer/internal/picture"
)

// Config is the per-host input of the rule.
type Config struct {
	Host          string   // this host's fqdn
	Exporters     []string // override; empty means discover
	HonourAllowed bool
	// Absent are this host's exporters that are not connected now but
	// still count: the caller drops one when its grace runs out.
	Absent map[string]bool
}

// Decision is the outcome for one person.
type Decision struct {
	Allow  bool
	Reason string   // one line, for the log and for the user
	Places []string // places that justify an allow, sorted
	Soon   bool     // deny that an acquire in flight could change
	// Matched is the first of the names, in their order, that matched a
	// holder or an allowed entry of a place that justifies an allow.
	Matched string
	// Absent lists the exporters, not connected, through which alone
	// the places justify an allow; nil when a connected one does.
	Absent []string
}

// UserPart returns the text after the last "/" of a holder entry.
func UserPart(holder string) string {
	return holder[strings.LastIndex(holder, "/")+1:]
}

// HostExporters returns the exporter names that run on this host: the
// override when set, else the exporters of resources proxied by it.
// Empty names never match, so a blank host or exporter fails closed.
func HostExporters(p picture.Picture, c Config) map[string]bool {
	out := map[string]bool{}
	if len(c.Exporters) > 0 {
		for _, e := range c.Exporters {
			if e != "" {
				out[e] = true
			}
		}
		return out
	}
	host := normHost(c.Host)
	if host == "" {
		return out
	}
	for _, r := range p.Resources {
		if r.Exporter != "" && normHost(r.Proxy) == host {
			out[r.Exporter] = true
		}
	}
	return out
}

// Connected returns this host's exporters that have resources in the
// picture: with the override, the listed ones the coordinator knows.
func Connected(p picture.Picture, c Config) map[string]bool {
	if len(c.Exporters) == 0 {
		return HostExporters(p, c)
	}
	listed := HostExporters(p, c)
	out := map[string]bool{}
	for _, r := range p.Resources {
		if listed[r.Exporter] {
			out[r.Exporter] = true
		}
	}
	return out
}

// Counted returns the exporters whose places count: the connected
// ones and the absent ones still within their grace.
func Counted(p picture.Picture, c Config) map[string]bool {
	out := Connected(p, c)
	for e, ok := range c.Absent {
		if ok && e != "" {
			out[e] = true
		}
	}
	return out
}

func normHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// Decide reports whether the person known by names may log in.
func Decide(names []string, p picture.Picture, c Config) Decision {
	if !p.Complete {
		return Decision{Reason: "no current picture of the coordinator"}
	}
	connected := Connected(p, c)
	exporters := Counted(p, c)
	var places []string
	absent := map[string]bool{}
	viaConnected := false
	matched := len(names)
	for name, pl := range p.Places {
		if !OnHost(pl, exporters) {
			continue
		}
		i := matchIndex(names, pl.Holder)
		// An allowed entry counts only while someone holds the place.
		if c.HonourAllowed && pl.Holder != "" {
			for _, e := range pl.Allowed {
				if j := matchIndex(names, e); j >= 0 && (i < 0 || j < i) {
					i = j
				}
			}
		}
		if i >= 0 {
			matched = min(matched, i)
			places = append(places, name)
			if OnHost(pl, connected) {
				viaConnected = true
			}
			for _, e := range exportersOf(pl) {
				if !connected[e] && c.Absent[e] {
					absent[e] = true
				}
			}
		}
	}
	if len(places) == 0 {
		return Decision{Reason: "holds no place on this host", Soon: true}
	}
	slices.Sort(places)
	d := Decision{
		Allow:   true,
		Reason:  "holds " + strings.Join(places, ", "),
		Places:  places,
		Matched: names[matched],
	}
	if !viaConnected {
		d.Absent = slices.Sorted(maps.Keys(absent))
		d.Reason += " (exporter " + strings.Join(d.Absent, ", ") + " not connected)"
	}
	return d
}

// exportersOf returns the exporters named by a place's resources.
func exportersOf(pl picture.Place) []string {
	var out []string
	for _, r := range pl.Resources {
		if exp, _, ok := strings.Cut(r, "/"); ok && !slices.Contains(out, exp) {
			out = append(out, exp)
		}
	}
	return out
}

// OnHost reports whether one of the place's resources belongs to an
// exporter in exporters.
func OnHost(pl picture.Place, exporters map[string]bool) bool {
	for _, r := range pl.Resources {
		exp, _, ok := strings.Cut(r, "/")
		if ok && exporters[exp] {
			return true
		}
	}
	return false
}

// matchIndex returns the index of the first name that matches entry,
// -1 if none does.
func matchIndex(names []string, entry string) int {
	for i, n := range names {
		switch {
		case n == "":
		case strings.Contains(n, "/"):
			if n == entry {
				return i
			}
		case n == UserPart(entry):
			return i
		}
	}
	return -1
}
