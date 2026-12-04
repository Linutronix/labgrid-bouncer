// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Linutronix/labgrid-bouncer/internal/termtext"
)

// localExporter is a labgrid-exporter process on this host and the
// name it registers with; name is "" when that cannot be told.
type localExporter struct {
	pid  int
	name string
	why  string // when name is ""
}

// localExporters lists the labgrid-exporter processes in /proc.
func (v *verifier) localExporters() []localExporter {
	ents, err := os.ReadDir(v.root() + "/proc")
	if err != nil {
		return nil
	}
	var out []localExporter
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		b, err := os.ReadFile(v.root() + "/proc/" + e.Name() + "/cmdline")
		if err != nil {
			continue
		}
		args, ok := exporterArgs(strings.Split(strings.TrimRight(string(b), "\x00"), "\x00"))
		if !ok {
			continue
		}
		x := localExporter{pid: pid}
		name, given, sure := exporterName(args)
		switch {
		case !sure:
			x.why = "its command line cannot be read with certainty"
		case given:
			x.name = name
		default:
			x.name, x.why = v.hostnameOf(pid)
		}
		out = append(out, x)
	}
	return out
}

// exporterArgs are the arguments labgrid-exporter's own parser reads,
// when argv runs it: as the script, through env and an interpreter,
// as the module's file, or as python -m labgrid.remote.exporter.
func exporterArgs(argv []string) ([]string, bool) {
	i := 0
	if len(argv) > 0 && path.Base(argv[0]) == "env" {
		for i = 1; i < len(argv) && (strings.HasPrefix(argv[i], "-") || strings.Contains(argv[i], "=")); i++ {
			if argv[i] == "-u" || argv[i] == "-C" {
				i++
			}
		}
	}
	if i < len(argv) && exporterScript(argv[i]) {
		return argv[i+1:], true
	}
	// Any interpreter or wrapper that runs the script as its argument.
	if i+1 < len(argv) && exporterScript(argv[i+1]) {
		return argv[i+2:], true
	}
	if i >= len(argv) || !strings.HasPrefix(path.Base(argv[i]), "python") {
		return nil, false
	}
	for i++; i < len(argv); i++ {
		switch a := argv[i]; {
		case a == "-m" && i+1 < len(argv):
			if argv[i+1] == "labgrid.remote.exporter" {
				return argv[i+2:], true
			}
			return nil, false
		case a == "-mlabgrid.remote.exporter":
			return argv[i+1:], true
		case a == "-X" || a == "-W":
			i++
		case strings.HasPrefix(a, "-c") || strings.HasPrefix(a, "-m") || a == "-":
			return nil, false
		case strings.HasPrefix(a, "-"):
		default:
			if exporterScript(a) {
				return argv[i+1:], true
			}
			return nil, false
		}
	}
	return nil, false
}

// exporterScript reports labgrid-exporter's entry point or the
// module's own file.
func exporterScript(a string) bool {
	return path.Base(a) == "labgrid-exporter" || strings.HasSuffix(a, "labgrid/remote/exporter.py")
}

// exporterLong are labgrid-exporter's long options (argparse, which
// takes any unambiguous prefix), and whether each takes a value.
var exporterLong = map[string]bool{"coordinator": true, "name": true, "hostname": true, "fqdn": false,
	"debug": false, "isolated": false, "pystuck": false, "pystuck-port": true, "help": false}

// exporterName reads -n/--name from labgrid-exporter's arguments:
// given is false when they name none (the exporter then registers
// with the host name), sure is false for what argparse might read
// otherwise.
func exporterName(args []string) (name string, given, sure bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return name, given, true
		case strings.HasPrefix(a, "--"):
			opt, val, hasVal := strings.Cut(a[2:], "=")
			var match []string
			for o := range exporterLong {
				if o == opt {
					match = []string{o}
					break
				}
				if opt != "" && strings.HasPrefix(o, opt) {
					match = append(match, o)
				}
			}
			if len(match) != 1 {
				return "", false, false
			}
			if !exporterLong[match[0]] {
				continue
			}
			if !hasVal {
				if i+1 >= len(args) {
					return "", false, false
				}
				i++
				val = args[i]
			}
			if match[0] == "name" {
				name, given = val, true
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
		chars:
			for j := 1; j < len(a); j++ {
				switch c := a[j]; c {
				case 'd', 'i', 'h':
					continue
				case 'c', 'n':
					val := a[j+1:]
					if val == "" {
						if i+1 >= len(args) {
							return "", false, false
						}
						i++
						val = args[i]
					}
					if c == 'n' {
						name, given = val, true
					}
					break chars
				default:
					return "", false, false
				}
			}
		}
	}
	return name, given, true
}

// hostnameOf is the host name a process sees, when it shares the UTS
// namespace check-setup reads it from.
func (v *verifier) hostnameOf(pid int) (string, string) {
	const why = "it registers with its host name, which check-setup cannot read for it"
	own, err1 := os.Readlink(v.root() + "/proc/self/ns/uts")
	its, err2 := os.Readlink(v.root() + "/proc/" + strconv.Itoa(pid) + "/ns/uts")
	if err1 != nil || err2 != nil || own != its {
		return "", why
	}
	b, err := os.ReadFile(v.root() + "/proc/sys/kernel/hostname")
	if err != nil || strings.TrimSpace(string(b)) == "" {
		return "", why
	}
	return strings.TrimSpace(string(b)), ""
}

// otherExporters reports labgrid-exporter processes on this host
// whose name is not an exporter the daemon counts: check-setup saw
// none of their resources, so one reachable without ssh is not
// reported. It returns how many there are.
func (v *verifier) otherExporters() int {
	counted := slices.Concat(v.status.Exporters, absentNames(*v.status), v.cfg.Exporters)
	n := 0
	for _, x := range v.localExporters() {
		if x.name != "" && slices.Contains(counted, x.name) {
			continue
		}
		n++
		pid := strconv.Itoa(x.pid)
		if x.name == "" {
			// It may be one the daemon counts under a name read
			// elsewhere, as an exporter in a container is.
			v.addGated(lvOpen, "resources: an exporter whose name is unknown ("+x.why+") runs on this host (pid "+pid+"); check-setup cannot tell whether the bouncer counts it",
				"the bouncer counts "+countedText(counted)+". If this exporter registers under such a name, its resources were examined. If not, check-setup examined none of them: one that labgrid clients reach without ssh to this host is not reported, and holders of its places are refused here",
				"find its name (the first part of each line labgrid-client resources prints); if the bouncer does not count it, list it in exporters = [...] in "+v.cfgPath+", then: "+v.restartFix()+". This finding stays while check-setup cannot read the name")
			continue
		}
		v.addGated(lvOpen, "resources: exporter "+termtext.Line(x.name)+" runs on this host (pid "+pid+"), and the bouncer does not count it",
			"check-setup examined none of its resources: one that labgrid clients reach without ssh to this host is not reported; holders of its places are refused here",
			"list it in exporters = [...] in "+v.cfgPath+" (the name it registers with, the first part of each line labgrid-client resources prints), then: "+v.restartFix())
	}
	return n
}

// countedText names the exporters the daemon counts, for a finding.
func countedText(names []string) string {
	if len(names) == 0 {
		return "no exporter"
	}
	var out []string
	for _, n := range slices.Compact(slices.Sorted(slices.Values(names))) {
		out = append(out, termtext.Line(n))
	}
	return "the exporters " + strings.Join(out, ", ")
}
