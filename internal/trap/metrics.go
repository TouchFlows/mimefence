package trap

import (
	"math"
	"sync/atomic"
	"time"

	"github.com/TouchFlows/mimefence/internal/verdict"
)

var latencyBucketsMs = [...]float64{10, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000}

// LatencyBucket is one Prometheus histogram bucket for trap latency.
type LatencyBucket struct {
	UpperBoundMs float64
	Count        uint64
}

// MetricsSnapshot is a consistent copy of the trap counters for one scrape.
type MetricsSnapshot struct {
	Evaluated          uint64
	Skipped            uint64
	Timeout            uint64
	Error              uint64
	QueueFull          uint64
	CanaryLabelChanges uint64
	BaitLabelChanges   uint64
	WouldFlagMedium    uint64
	WouldFlagHigh      uint64
	LatencyCount       uint64
	LatencySumMs       uint64
	LatencyBuckets     []LatencyBucket
}

// Metrics holds trap-specific counters. It lives across SIGHUP reloads so a new
// shadow worker keeps the same totals.
type Metrics struct {
	evaluated atomic.Uint64
	skipped   atomic.Uint64
	timeout   atomic.Uint64
	failed    atomic.Uint64
	queueFull atomic.Uint64

	canary atomic.Uint64
	bait   atomic.Uint64

	wouldMedium atomic.Uint64
	wouldHigh   atomic.Uint64

	latencyCount   atomic.Uint64
	latencySumMs   atomic.Uint64
	latencyBuckets [len(latencyBucketsMs) + 1]atomic.Uint64
}

// NewMetrics returns empty trap counters.
func NewMetrics() *Metrics {
	return &Metrics{}
}

// Record adds one shadow result. Queue-full jobs count as an outcome but are
// not added to the latency histogram because no probe ran.
func (m *Metrics) Record(result Result, latency time.Duration) {
	if m == nil {
		return
	}
	switch result.Status {
	case StatusEvaluated:
		m.evaluated.Add(1)
	case StatusSkipped:
		m.skipped.Add(1)
	case StatusTimeout:
		m.timeout.Add(1)
	case StatusError:
		m.failed.Add(1)
	case StatusQueueFull:
		m.queueFull.Add(1)
		return
	default:
		return
	}
	for _, signal := range result.Signals {
		switch signal {
		case SignalCanaryLabelChange:
			m.canary.Add(1)
		case SignalBaitLabelChange:
			m.bait.Add(1)
		}
	}
	if result.WouldFlag {
		switch result.WouldSeverity {
		case verdict.SeverityMedium:
			m.wouldMedium.Add(1)
		case verdict.SeverityHigh:
			m.wouldHigh.Add(1)
		}
	}
	ms := uint64(max(latency.Milliseconds(), int64(0)))
	idx := 0
	for idx < len(latencyBucketsMs) && float64(ms) > latencyBucketsMs[idx] {
		idx++
	}
	m.latencyCount.Add(1)
	m.latencySumMs.Add(ms)
	m.latencyBuckets[idx].Add(1)
}

// Snapshot returns a copy of the counters. A nil receiver returns zeros with
// the standard bucket layout.
func (m *Metrics) Snapshot() MetricsSnapshot {
	if m == nil {
		m = &Metrics{}
	}
	s := MetricsSnapshot{LatencyBuckets: make([]LatencyBucket, 0, len(latencyBucketsMs)+1)}
	s.Evaluated = m.evaluated.Load()
	s.Skipped = m.skipped.Load()
	s.Timeout = m.timeout.Load()
	s.Error = m.failed.Load()
	s.QueueFull = m.queueFull.Load()
	s.CanaryLabelChanges = m.canary.Load()
	s.BaitLabelChanges = m.bait.Load()
	s.WouldFlagMedium = m.wouldMedium.Load()
	s.WouldFlagHigh = m.wouldHigh.Load()
	s.LatencyCount = m.latencyCount.Load()
	s.LatencySumMs = m.latencySumMs.Load()
	for i, bound := range latencyBucketsMs {
		s.LatencyBuckets = append(s.LatencyBuckets, LatencyBucket{UpperBoundMs: bound, Count: m.latencyBuckets[i].Load()})
	}
	s.LatencyBuckets = append(s.LatencyBuckets, LatencyBucket{UpperBoundMs: math.Inf(1), Count: m.latencyBuckets[len(latencyBucketsMs)].Load()})
	return s
}
