// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/metrics"
	"github.com/Linutronix/labgrid-bouncer/internal/rule"
)

// Reason labels. Labels never carry a name: names are unbounded and
// personal.
const (
	// Login checks.
	reasonHolds         = "holds_place"
	reasonHoldsAbsent   = "holds_place_exporter_absent"
	reasonNoPlace       = "no_place"
	reasonNoPicture     = "no_coordinator_picture"
	reasonHostUnknown   = "host_unknown"
	reasonNoName        = "no_name"
	reasonCheckRefused  = "check_refused"
	reasonEarlierRefuse = "earlier_call_refused"
	// reasonNotRecorded: an enforce-mode login refused because its
	// session record could not be written.
	reasonNotRecorded  = "not_recorded"
	reasonNotDelivered = "not_delivered"
	reasonAwaiting     = "awaiting_place_change"
	// Requests that are not a login check.
	reasonCaller     = "caller_refused"
	reasonBadRequest = "bad_request"
	reasonVersion    = "version_mismatch"
	reasonProcess    = "process_mismatch"

	reasonOther        = "other"
	endCoordinatorLost = "coordinator_lost"
)

var (
	allowReasons = []string{reasonHolds, reasonHoldsAbsent}
	denyReasons  = []string{reasonNoPlace, reasonNoPicture, reasonHostUnknown, reasonNoName,
		reasonCheckRefused, reasonEarlierRefuse, reasonProcess, reasonNotRecorded, reasonOther}
	checkReasons   = slices.Concat(allowReasons, denyReasons, []string{reasonNotDelivered, reasonAwaiting})
	refusedReasons = []string{reasonCaller, reasonBadRequest, reasonVersion, reasonOther}
	endReasons     = []string{reasonNoPlace, endCoordinatorLost}
)

// countAs says which counter a reply goes to.
type countAs int

const (
	countNone    countAs = iota // confirmed probes, root's requests, pending answers that settle later
	countLogin                  // checks_total
	countRefused                // requests_refused_total
	// countPending: an observe-mode call with no decision of its own
	// that counts, as the login counts once under its journal outcome.
	countPending
)

const (
	// MetricsEvery is the interval of the metrics file's writes.
	MetricsEvery = 15 * time.Second
	metricsEvery = MetricsEvery
	// metricsPoll is how often the gauges are compared with the ones
	// last written, so that a change reaches the file within it.
	metricsPoll = time.Second
)

// verdict is a decision with its reason label.
type verdict struct {
	rule.Decision
	code string
}

// ruleVerdict labels a decision of rule.Decide on a picture that is
// complete or not.
func ruleVerdict(dec rule.Decision, complete bool) verdict {
	switch {
	case !complete:
		return verdict{dec, reasonNoPicture}
	case dec.Allow && len(dec.Absent) > 0:
		return verdict{dec, reasonHoldsAbsent}
	case dec.Allow:
		return verdict{dec, reasonHolds}
	}
	return verdict{dec, reasonNoPlace}
}

// counters count since the daemon started.
type counters struct {
	mu      sync.Mutex
	checks  map[[2]string]uint64 // outcome, reason
	refused map[string]uint64
	ended   map[string]uint64
}

func (c *counters) check(outcome, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.checks == nil {
		c.checks = map[[2]string]uint64{}
	}
	c.checks[[2]string{outcome, reason}]++
}

func (c *counters) refuse(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refused == nil {
		c.refused = map[string]uint64{}
	}
	c.refused[reason]++
}

func (c *counters) end(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended == nil {
		c.ended = map[string]uint64{}
	}
	c.ended[reason]++
}

// countReply counts a reply to the check socket: a login once, under
// its outcome (handle leaves out sshd's second call for an admitted
// login); a refused request under its reason; a probe the daemon
// confirmed as setup's, and root's requests, nowhere. req is nil when
// none was read.
func (d *Daemon) countReply(req *Request, r Reply, delivered bool) {
	pick := func(valid []string) string {
		if slices.Contains(valid, r.code) {
			return r.code
		}
		return reasonOther
	}
	switch r.count {
	case countRefused:
		d.stats.refuse(pick(refusedReasons))
		return
	case countNone:
		return
	case countPending:
		if delivered {
			d.stats.check("pending", reasonAwaiting)
		}
		return
	}
	observing := req != nil && req.Observe
	switch {
	case !delivered && observing:
		// The check answers sshd with the previous rule either way.
	case !delivered:
		// The check refuses when it gets no answer.
		d.stats.check("denied", reasonNotDelivered)
	case r.Pending:
		d.stats.check("pending", reasonAwaiting)
	case r.Allow:
		d.stats.check("allowed", pick(allowReasons))
	case observing:
		d.stats.check("would_deny", pick(denyReasons))
	default:
		d.stats.check("denied", pick(denyReasons))
	}
}

// endReason labels a session the reaper ends: without a complete
// picture only the coordinator grace ends one, with it only the rule.
func endReason(complete bool) string {
	if complete {
		return reasonNoPlace
	}
	return endCoordinatorLost
}

// gaugeValues are the gauges whose change is written at once. The
// coordinator's timestamp is left out: it moves with every message.
type gaugeValues struct {
	connected                          bool
	known, exporters, places, sessions int

	observing                 bool
	coordinatorUpdated        time.Time
	tableFailures, expFailure uint64
}

// gauges reads the state under d.mu, as status does.
func (d *Daemon) gauges() gaugeValues {
	d.mu.Lock()
	defer d.mu.Unlock()
	snap, _ := d.Store.Snapshot()
	cfg := d.ruleCfg(d.now())
	g := gaugeValues{
		connected:          snap.Complete,
		known:              len(d.exporters),
		sessions:           len(d.Table.List()) + len(d.Table.Left()),
		observing:          d.Cfg.Observe(),
		coordinatorUpdated: snap.Updated,
		tableFailures:      d.Table.WriteFailures(),
	}
	if d.exportersW != nil {
		g.expFailure = d.exportersW.Failures()
	}
	if snap.Complete {
		g.exporters = len(rule.Connected(snap, cfg))
	}
	counted := rule.Counted(snap, cfg)
	for _, pl := range snap.Places {
		if pl.Holder != "" && rule.OnHost(pl, counted) {
			g.places++
		}
	}
	return g
}

// changeKey is the part of g whose change is written at once.
func (g gaugeValues) changeKey() [5]int {
	c := 0
	if g.connected {
		c = 1
	}
	return [5]int{c, g.known, g.exporters, g.places, g.sessions}
}

// MetricsText is the daemon's metrics in Prometheus's text format.
func (d *Daemon) MetricsText() []byte {
	text, _ := d.metricsNow()
	return text
}

func (d *Daemon) metricsNow() ([]byte, gaugeValues) {
	// Before d.mu: the journal's lock is held across its file I/O.
	lost := 0
	if d.Journal != nil {
		lost, _ = d.Journal.Lost()
	}
	g := d.gauges()
	d.stats.mu.Lock()
	checks := make([]metrics.Sample, 0, len(checkReasons)*2)
	add := func(outcome string, reasons []string) {
		for _, r := range reasons {
			checks = append(checks, metrics.Sample{
				Labels: []metrics.Label{{Name: "outcome", Value: outcome}, {Name: "reason", Value: r}},
				Value:  float64(d.stats.checks[[2]string{outcome, r}])})
		}
	}
	add("allowed", allowReasons)
	add("denied", append(slices.Clone(denyReasons), reasonNotDelivered))
	add("would_deny", denyReasons)
	add("pending", []string{reasonAwaiting})
	var refused []metrics.Sample
	for _, r := range refusedReasons {
		refused = append(refused, metrics.Sample{Labels: []metrics.Label{{Name: "reason", Value: r}},
			Value: float64(d.stats.refused[r])})
	}
	var ended []metrics.Sample
	for _, r := range endReasons {
		ended = append(ended, metrics.Sample{Labels: []metrics.Label{{Name: "reason", Value: r}},
			Value: float64(d.stats.ended[r])})
	}
	d.stats.mu.Unlock()

	one := func(v float64) []metrics.Sample { return []metrics.Sample{{Value: v}} }
	unix := func(t time.Time) float64 {
		if t.IsZero() {
			return 0
		}
		return float64(t.UnixNano()) / 1e9
	}
	b2f := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	fams := []metrics.Family{
		{Name: "labgrid_bouncer_build_info", Type: metrics.Gauge,
			Help: "Always 1; the labels name the daemon's version and the Go version it was built with.",
			Samples: []metrics.Sample{{Labels: []metrics.Label{
				{Name: "version", Value: d.Version}, {Name: "goversion", Value: runtime.Version()}}, Value: 1}}},
		{Name: "labgrid_bouncer_mode", Type: metrics.Gauge,
			Help: "Always 1; the label is the daemon's mode, observe or enforce.",
			Samples: []metrics.Sample{{Labels: []metrics.Label{
				{Name: "mode", Value: modeName(g.observing)}}, Value: 1}}},
		{Name: "labgrid_bouncer_coordinator_connected", Type: metrics.Gauge,
			Help:    "1 while the daemon has a complete, current picture of the coordinator, else 0.",
			Samples: one(b2f(g.connected))},
		{Name: "labgrid_bouncer_coordinator_last_update_timestamp_seconds", Type: metrics.Gauge,
			Help:    "When the coordinator last sent anything (unix time), 0 before its first message. The coordinator sends only changes, so an old value alone is no fault.",
			Samples: one(unix(g.coordinatorUpdated))},
		{Name: "labgrid_bouncer_exporters_known", Type: metrics.Gauge,
			Help:    "Exporters of this host the daemon knows: listed, or discovered and not yet forgotten.",
			Samples: one(float64(g.known))},
		{Name: "labgrid_bouncer_exporters_connected", Type: metrics.Gauge,
			Help:    "Exporters of this host with resources in the coordinator's current picture; 0 while coordinator_connected is 0.",
			Samples: one(float64(g.exporters))},
		{Name: "labgrid_bouncer_places_held", Type: metrics.Gauge,
			Help:    "Places on this host that someone holds, as of the coordinator's last picture: while coordinator_connected is 0 this is the last known value.",
			Samples: one(float64(g.places))},
		{Name: "labgrid_bouncer_sessions_open", Type: metrics.Gauge,
			Help:    "Recorded sessions, including logins gone whose session scope still has processes.",
			Samples: one(float64(g.sessions))},
		{Name: "labgrid_bouncer_checks_total", Type: metrics.Counter,
			Help: "Logins decided since the daemon started, each once, by outcome and reason. " +
				"sshd's second call for a login it admits counts nowhere, unless its answer differs from the first. " +
				"would_deny is a refusal in observe mode, where a login counts once, under its first " +
				"outcome, the one the journal records: when it settles, if it was answered pending; sshd's " +
				"next call while it settles counts as pending, and later calls for the login count nowhere, " +
				"with the journal on or off. " +
				"not_delivered is an enforce-mode answer " +
				"the check did not receive, which refuses the login.",
			Samples: checks},
		{Name: "labgrid_bouncer_requests_refused_total", Type: metrics.Counter,
			Help: "Requests on the check socket refused without a login decision, by reason: a caller " +
				"that is not sshd's check, a malformed request, or a request of another protocol version " +
				"(version_mismatch: the daemon runs another build than the check; restart it). Probes the daemon confirmed as setup's or check-setup's are not counted.",
			Samples: refused},
		{Name: "labgrid_bouncer_sessions_ended_total", Type: metrics.Counter,
			Help:    "Sessions ended since the daemon started, by reason; in observe mode, sessions that would have been ended.",
			Samples: ended},
		{Name: "labgrid_bouncer_observations_lost_total", Type: metrics.Counter,
			Help:    "Observe-mode journal entries dropped because the journal could not be written.",
			Samples: one(float64(lost))},
		{Name: "labgrid_bouncer_state_write_failures_total", Type: metrics.Counter,
			Help: "Failed attempts to write the session table or the exporter memory. While the session table " +
				"cannot be written, enforce mode refuses gated logins and a restarted daemon would forget the " +
				"session scopes recorded since; in observe mode a restarted daemon would not know the logins " +
				"admitted since. A failed exporter memory write refuses nothing: a restarted daemon starts from " +
				"the exporter memory last written.",
			Samples: one(float64(g.tableFailures + g.expFailure))},
		{Name: "labgrid_bouncer_start_time_seconds", Type: metrics.Gauge,
			Help:    "When the daemon started (unix time).",
			Samples: one(unix(d.Started))},
	}
	return metrics.Text(fams), g
}

// WriteMetrics writes the metrics to path every 15 s and within a
// second of a gauge's change until ctx ends, then removes the file. A
// failure to write is logged and never reaches admissions or the
// reaper.
func (d *Daemon) WriteMetrics(ctx context.Context, path string) {
	every, poll := d.metricsEvery, d.metricsPoll
	if every <= 0 {
		every = metricsEvery
	}
	if poll <= 0 {
		poll = metricsPoll
	}
	f := &metrics.File{Path: path, Root: d.metricsRoot, Log: d.log()}
	d.metricsMu.Lock()
	d.metricsPath, d.metricsWritten = path, time.Time{}
	d.metricsMu.Unlock()
	var last [5]int
	write := func() {
		text, g := d.metricsNow()
		last = g.changeKey()
		if f.Write(text) == nil {
			d.metricsMu.Lock()
			d.metricsWritten = time.Now()
			d.metricsMu.Unlock()
		}
	}
	write()
	tEvery, tPoll := time.NewTicker(every), time.NewTicker(poll)
	defer tEvery.Stop()
	defer tPoll.Stop()
	for {
		select {
		case <-ctx.Done():
			// A file left after a clean stop would be scraped as current.
			f.Remove()
			d.metricsMu.Lock()
			d.metricsPath, d.metricsWritten = "", time.Time{}
			d.metricsMu.Unlock()
			return
		case <-tEvery.C:
			write()
		case <-tPoll.C:
			if d.gauges().changeKey() != last {
				write()
			}
		}
	}
}

// MetricsReply answers a root caller's metrics request.
type MetricsReply struct {
	Metrics string `json:"metrics"`
	Version int    `json:"version,omitempty"` // the daemon's ProtocolVersion
}

// AskMetrics dials the socket and returns the daemon's metrics text.
func AskMetrics(socket string, timeout time.Duration) (string, error) {
	var r MetricsReply
	err := askRoot(socket, Request{Op: "metrics", Version: ProtocolVersion}, timeout, &r)
	return r.Metrics, err
}

// metricsState is the metrics file being written ("" for none) and
// when a write of it last succeeded.
func (d *Daemon) metricsState() (string, time.Time) {
	d.metricsMu.Lock()
	defer d.metricsMu.Unlock()
	return d.metricsPath, d.metricsWritten
}
