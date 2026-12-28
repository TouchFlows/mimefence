package main

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/TouchFlows/mimefence/internal/adapter/milter"
)

// newMetricsServer builds the metrics HTTP server with bounded read and write
// timeouts so a slow client cannot hold a connection open.
func newMetricsServer(addr string, srv *milter.Server) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           newMetricsHandler(srv),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// newMetricsHandler serves the Milter counters and scan-duration histogram in
// the Prometheus text format at /metrics.
func newMetricsHandler(srv *milter.Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		writeMetrics(w, srv.Metrics())
	})
	return mux
}

func writeMetrics(w io.Writer, m milter.Metrics) {
	counter := func(name, help string, value uint64) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, value)
	}
	counter("mimefence_milter_scans_total", "Messages scanned by the Milter.", m.Scans)
	counter("mimefence_milter_clean_total", "Scanned messages with status clean.", m.Clean)
	counter("mimefence_milter_suspicious_total", "Scanned messages with status suspicious.", m.Suspicious)
	counter("mimefence_milter_unavailable_total", "Scanned messages with status unavailable.", m.Unavailable)
	counter("mimefence_milter_rejected_total", "Suspicious messages rejected in enforce mode.", m.Rejected)
	counter("mimefence_milter_quarantined_total", "Suspicious messages tagged for quarantine in quarantine mode.", m.Quarantined)
	counter("mimefence_milter_tempfailed_total", "Messages deferred because the scan was unavailable.", m.Tempfailed)

	fmt.Fprint(w, "# HELP mimefence_milter_scan_duration_ms Scan duration in milliseconds.\n# TYPE mimefence_milter_scan_duration_ms histogram\n")
	var cumulative uint64
	for _, b := range m.DurationBuckets {
		cumulative += b.Count
		le := "+Inf"
		if !math.IsInf(b.UpperBoundMs, 1) {
			le = strconv.FormatFloat(b.UpperBoundMs, 'f', -1, 64)
		}
		fmt.Fprintf(w, "mimefence_milter_scan_duration_ms_bucket{le=%q} %d\n", le, cumulative)
	}
	fmt.Fprintf(w, "mimefence_milter_scan_duration_ms_sum %d\n", m.DurationSumMs)
	fmt.Fprintf(w, "mimefence_milter_scan_duration_ms_count %d\n", m.DurationCount)
}
