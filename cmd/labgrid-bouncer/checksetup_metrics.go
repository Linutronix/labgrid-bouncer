// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"path"
	"strings"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/metrics"
	"github.com/Linutronix/labgrid-bouncer/internal/termtext"
)

// unitHides are trees the unit keeps the daemon from writing where
// node_exporter reads: ProtectSystem=full and ProtectHome=yes make them
// read-only or empty, PrivateTmp=yes gives the daemon its own /tmp.
var unitHides = []struct{ tree, why string }{
	{"/usr", "read-only for the daemon (ProtectSystem=full)"},
	{"/boot", "read-only for the daemon (ProtectSystem=full)"},
	{"/efi", "read-only for the daemon (ProtectSystem=full)"},
	{"/etc", "read-only for the daemon (ProtectSystem=full)"},
	{"/home", "hidden from the daemon (ProtectHome=yes)"},
	{"/root", "hidden from the daemon (ProtectHome=yes)"},
	{"/run/user", "hidden from the daemon (ProtectHome=yes)"},
	{"/tmp", "private to the daemon (PrivateTmp=yes), so node_exporter would not see the file"},
	{"/var/tmp", "private to the daemon (PrivateTmp=yes), so node_exporter would not see the file"},
}

// metricsFile reports a metrics_file the daemon cannot write. It never
// affects logins, so nothing here is an error. Links are not followed
// on the way, so the configured path is the one compared.
func (v *verifier) metricsFile() {
	p := v.cfg.MetricsFile
	if p == "" {
		return
	}
	dir := path.Dir(p)
	means := "the daemon does not write its metrics; logins and sessions are not affected"
	// The unit's hardening binds only a daemon the unit started.
	for _, h := range unitHides {
		if v.status == nil || v.status.Unit != unitName {
			break
		}
		if dir == h.tree || strings.HasPrefix(dir, h.tree+"/") {
			v.add(lvWarn, "metrics: metrics_file "+p+" is under "+h.tree+", which the service unit makes "+h.why,
				means, "set metrics_file in "+v.cfgPath+" to a file in node_exporter's textfile directory "+
					"(packaged: /var/lib/prometheus/node-exporter), then: "+v.restartFix())
			return
		}
	}
	err := metrics.DirSafe(v.root(), p)
	if err == nil {
		v.metricsWritten(p, means)
		return
	}
	text, fix := v.p.unroot(err.Error()), ""
	var de *metrics.DirError
	if errors.As(err, &de) {
		text = "metrics_file directory " + de.Dir + " " + v.p.unroot(de.Problem)
		fix = de.Fix
	}
	switch {
	case errors.Is(err, metrics.ErrDirMissing):
		fix = "mkdir -p " + dir + " (node_exporter's --collector.textfile.directory), or correct metrics_file in " + v.cfgPath
	case fix != "":
		fix += "; set metrics_file in " + v.cfgPath + ", then: " + v.restartFix()
	}
	v.add(lvWarn, "metrics: "+text, means, fix)
}

// metricsFresh is how recent the daemon's last write of the metrics
// file must be for check-setup to call it written.
const metricsFresh = 3 * daemon.MetricsEvery

// metricsWritten reports, for a metrics_file whose directory is fit,
// what the daemon says of its writes: ok only when it wrote p lately.
func (v *verifier) metricsWritten(p, means string) {
	st := v.status
	switch {
	case st == nil:
		v.add(lvInfo, "metrics: the directory of "+p+" is ready; whether the daemon writes the file is not known: it did not answer (see the daemon finding above)", "", "")
	case st.MetricsFile == "":
		v.add(lvWarn, "metrics: the running daemon writes no metrics file; the configuration names "+p,
			"it was started before metrics_file was set; "+means, v.restartFix())
	case st.MetricsFile != p:
		v.add(lvWarn, "metrics: the running daemon writes "+termtext.Line(st.MetricsFile)+"; the configuration names "+p,
			"it was started with another metrics_file; node_exporter does not find the metrics at "+p, v.restartFix())
	case st.MetricsWritten.IsZero():
		v.add(lvWarn, "metrics: the daemon has not written "+p+" yet", means, "see why: "+daemonLog(v.e.Sys))
	case time.Since(st.MetricsWritten) > metricsFresh:
		v.add(lvWarn, "metrics: the daemon last wrote "+p+" at "+st.MetricsWritten.UTC().Format("2006-01-02T15:04:05Z")+
			", more than "+metricsFresh.String()+" ago", "the file node_exporter reads is stale; logins and sessions are not affected",
			"see why: "+daemonLog(v.e.Sys))
	default:
		v.add(lvOK, "metrics: written to "+p+" by the daemon, last at "+st.MetricsWritten.UTC().Format("2006-01-02T15:04:05Z"), "", "")
	}
}
