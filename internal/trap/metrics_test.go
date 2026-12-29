package trap

import (
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestMetricsRecord(t *testing.T) {
	m := NewMetrics()
	m.Record(Result{
		Status:        StatusEvaluated,
		Signals:       []string{SignalCanaryLabelChange},
		WouldFlag:     true,
		WouldSeverity: verdict.SeverityMedium,
	}, 5*time.Millisecond)
	m.Record(Result{
		Status:        StatusEvaluated,
		Signals:       []string{SignalCanaryLabelChange, SignalBaitLabelChange},
		WouldFlag:     true,
		WouldSeverity: verdict.SeverityHigh,
	}, 60*time.Millisecond)
	m.Record(Result{Status: StatusSkipped}, 20*time.Millisecond)
	m.Record(Result{Status: StatusTimeout}, time.Second)
	m.Record(Result{Status: StatusError}, 2*time.Second)
	m.Record(Result{Status: StatusQueueFull}, 0)

	s := m.Snapshot()
	if s.Evaluated != 2 || s.Skipped != 1 || s.Timeout != 1 || s.Error != 1 || s.QueueFull != 1 {
		t.Fatalf("outcomes = %+v", s)
	}
	if s.CanaryLabelChanges != 2 || s.BaitLabelChanges != 1 {
		t.Fatalf("label changes = %+v", s)
	}
	if s.WouldFlagMedium != 1 || s.WouldFlagHigh != 1 {
		t.Fatalf("would flags = %+v", s)
	}
	if s.LatencyCount != 5 || s.LatencySumMs != 3085 {
		t.Fatalf("latency = count %d sum %d, want 5 and 3085", s.LatencyCount, s.LatencySumMs)
	}
	perBucket := map[float64]uint64{}
	for _, b := range s.LatencyBuckets {
		perBucket[b.UpperBoundMs] = b.Count
	}
	if perBucket[10] != 1 || perBucket[50] != 1 || perBucket[100] != 1 || perBucket[1000] != 1 || perBucket[2500] != 1 {
		t.Fatalf("latency buckets = %+v", s.LatencyBuckets)
	}
}

func TestMetricsNilSnapshotAndRecord(t *testing.T) {
	var m *Metrics
	m.Record(Result{Status: StatusEvaluated}, time.Millisecond)
	s := m.Snapshot()
	if s.Evaluated != 0 || len(s.LatencyBuckets) != len(latencyBucketsMs)+1 {
		t.Fatalf("nil snapshot = %+v", s)
	}
}
