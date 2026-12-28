package main

import (
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TouchFlows/mimefence/internal/adapter/milter"
)

// metricsServer owns the optional metrics HTTP listener. SIGHUP can move it to
// another address without replacing the Milter server or its counters.
type metricsServer struct {
	mu   sync.Mutex
	srv  *milter.Server
	logf func(format string, args ...any)
	addr string
	http *http.Server
}

func newMetricsServer(srv *milter.Server, logf func(format string, args ...any)) *metricsServer {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &metricsServer{srv: srv, logf: logf}
}

// newMetricsHTTPServer builds the metrics HTTP server with bounded read and
// write timeouts so a slow client cannot hold a connection open.
func newMetricsHTTPServer(addr string, srv *milter.Server) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           newMetricsHandler(srv),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// Apply serves metrics on addr. An empty addr disables the listener. When addr
// changes, the new listener starts before the old one is closed; if the new
// address cannot be opened, the old listener keeps serving.
func (m *metricsServer) Apply(addr string) error {
	addr = strings.TrimSpace(addr)
	m.mu.Lock()
	defer m.mu.Unlock()
	if addr == m.addr {
		return nil
	}
	if addr == "" {
		if m.http != nil {
			_ = m.http.Close()
			m.http = nil
		}
		m.addr = ""
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	hs := newMetricsHTTPServer("", m.srv)
	old := m.http
	m.http = hs
	m.addr = addr
	go func() {
		if err := hs.Serve(ln); err != nil && err != http.ErrServerClosed {
			m.logf("metrics server: %v", err)
		}
	}()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// Close stops the current metrics listener.
func (m *metricsServer) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.http != nil {
		_ = m.http.Close()
		m.http = nil
	}
	m.addr = ""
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

	fmt.Fprint(w, "# HELP mimefence_milter_rule_matches_total Scanned messages with at least one finding for a rule, by mode and rule.\n# TYPE mimefence_milter_rule_matches_total counter\n")
	for _, c := range m.RuleMatches {
		fmt.Fprintf(w, "mimefence_milter_rule_matches_total{mode=\"%s\",rule=\"%s\"} %d\n", promLabelValue(c.Mode), promLabelValue(c.RuleID), c.Count)
	}
	fmt.Fprint(w, "# HELP mimefence_milter_decisions_total Milter decisions for scanned messages, by mode and decision.\n# TYPE mimefence_milter_decisions_total counter\n")
	for _, c := range m.Decisions {
		fmt.Fprintf(w, "mimefence_milter_decisions_total{mode=\"%s\",decision=\"%s\"} %d\n", promLabelValue(c.Mode), promLabelValue(c.Decision), c.Count)
	}
}

var promLabelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func promLabelValue(s string) string {
	return promLabelEscaper.Replace(s)
}
