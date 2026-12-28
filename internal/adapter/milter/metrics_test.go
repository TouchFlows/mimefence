package milter

import (
	"testing"
	"time"
)

func TestRecordDurationHistogram(t *testing.T) {
	srv, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	srv.recordDuration(5 * time.Millisecond)
	srv.recordDuration(60 * time.Millisecond)
	srv.recordDuration(time.Second)

	m := srv.Metrics()
	if m.DurationCount != 3 {
		t.Fatalf("duration count = %d, want 3", m.DurationCount)
	}
	if m.DurationSumMs != 1065 {
		t.Fatalf("duration sum ms = %d, want 1065", m.DurationSumMs)
	}
	if len(m.DurationBuckets) != len(scanDurationBucketsMs)+1 {
		t.Fatalf("bucket len = %d, want %d", len(m.DurationBuckets), len(scanDurationBucketsMs)+1)
	}
	// 5ms -> <=10, 60ms -> <=100, 1000ms -> <=1000.
	perBucket := map[float64]uint64{}
	for _, b := range m.DurationBuckets {
		perBucket[b.UpperBoundMs] = b.Count
	}
	if perBucket[10] != 1 || perBucket[100] != 1 || perBucket[1000] != 1 {
		t.Fatalf("buckets = %+v", m.DurationBuckets)
	}
}
