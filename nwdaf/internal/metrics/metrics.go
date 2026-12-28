// Package metrics exposes the pipeline to Prometheus.
//
// SUPIs are deliberately not used as labels: they are personal identifiers and
// would create one time series per subscriber. Per-UE detail is in the API.
package metrics

import (
	"log/slog"
	"sync"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/purvajitpatil/ue-trust/nwdaf/internal/trust"
)

type Metrics struct {
	events, assessed, changes *prometheus.CounterVec
	sinkErrors                prometheus.Counter
	trust                     prometheus.Histogram
	ues                       *prometheus.GaugeVec
	mu                        sync.Mutex
}

func New(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "uetrust_events_total", Help: "Control-plane events received"}, []string{"event", "source"}),
		assessed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "uetrust_windows_assessed_total", Help: "Windows assessed"}, []string{"verdict", "source"}),
		changes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "uetrust_level_changes_total", Help: "UEs that moved to another trust level"}, []string{"to"}),
		sinkErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "uetrust_history_write_errors_total", Help: "Failed TimescaleDB writes"}),
		trust: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "uetrust_trust_score", Help: "Trust scores assigned", Buckets: prometheus.LinearBuckets(10, 10, 10)}),
		ues: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "uetrust_ues", Help: "UEs at each trust level"}, []string{"level"}),
	}
	reg.MustRegister(m.events, m.assessed, m.changes, m.sinkErrors, m.trust, m.ues)
	for _, l := range []string{"trusted", "uncertain", "malicious"} {
		m.ues.WithLabelValues(l).Set(0)
		m.changes.WithLabelValues(l)
	}
	return m
}

// Seed counts the UEs already in the store at start-up.
func (m *Metrics) Seed(fleet []trust.Assessment) {
	for _, a := range fleet {
		m.ues.WithLabelValues(a.Level).Inc()
	}
}

func (m *Metrics) Received(e trust.Event) { m.events.WithLabelValues(e.Event, e.Source).Inc() }

func (m *Metrics) Assessed(a trust.Assessment, previous string) {
	m.assessed.WithLabelValues(a.Verdict, a.Source).Inc()
	m.trust.Observe(a.Trust)
	if a.Level == previous {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ues.WithLabelValues(a.Level).Inc()
	if previous != "" {
		m.ues.WithLabelValues(previous).Dec()
		m.changes.WithLabelValues(a.Level).Inc()
	}
}

func (m *Metrics) SinkFailed(err error) {
	m.sinkErrors.Inc()
	slog.Warn("history write failed", "error", err)
}
