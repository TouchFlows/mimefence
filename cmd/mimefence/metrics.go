package main

import (
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TouchFlows/mimefence/internal/adapter/milter"
	"github.com/TouchFlows/mimefence/internal/trap"
)

// metricsServer owns the optional metrics HTTP listener. SIGHUP can move it to
// another address without replacing the Milter server or its counters.
type metricsServer struct {
	mu   sync.Mutex
	srv  *milter.Server
	trap *trap.Metrics
	logf func(format string, args ...any)
	addr string
	http *http.Server
}

func newMetricsServer(srv *milter.Server, trapMetrics *trap.Metrics, logf func(format string, args ...any)) *metricsServer {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &metricsServer{srv: srv, trap: trapMetrics, logf: logf}
}

// newMetricsHTTPServer builds the metrics HTTP server with bounded read and
// write timeouts so a slow client cannot hold a connection open.
func newMetricsHTTPServer(addr string, srv *milter.Server, trapMetrics *trap.Metrics) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           newMetricsHandler(srv, trapMetrics),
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
	hs := newMetricsHTTPServer("", m.srv, m.trap)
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

// newMetricsHandler serves the Milter and trap metrics in the Prometheus text
// format at /metrics.
func newMetricsHandler(srv *milter.Server, trapMetrics *trap.Metrics) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		rss, _ := processRSSBytes()
		writeMetrics(w, srv.Metrics(), trapMetrics.Snapshot(), rss)
	})
	return mux
}

// processRSSBytes returns the process resident set size from /proc/self/statm.
// It includes native memory such as the ONNX Runtime arena.
func processRSSBytes() (uint64, error) {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, fmt.Errorf("statm has %d fields", len(fields))
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("statm resident pages: %w", err)
	}
	return pages * uint64(os.Getpagesize()), nil
}

func writeMetrics(w io.Writer, m milter.Metrics, t trap.MetricsSnapshot, rss uint64) {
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
	fmt.Fprintf(w, "# HELP mimefence_process_resident_memory_bytes Resident memory size of the process in bytes.\n# TYPE mimefence_process_resident_memory_bytes gauge\nmimefence_process_resident_memory_bytes %d\n", rss)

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
	fmt.Fprint(w, "# HELP mimefence_trap_outcomes_total Shadow trap outcomes by status.\n# TYPE mimefence_trap_outcomes_total counter\n")
	for _, item := range []struct {
		status string
		value  uint64
	}{
		{trap.StatusEvaluated, t.Evaluated},
		{trap.StatusSkipped, t.Skipped},
		{trap.StatusTimeout, t.Timeout},
		{trap.StatusError, t.Error},
		{trap.StatusQueueFull, t.QueueFull},
	} {
		fmt.Fprintf(w, "mimefence_trap_outcomes_total{status=%q} %d\n", item.status, item.value)
	}
	fmt.Fprint(w, "# HELP mimefence_trap_label_changes_total Shadow trap label changes by signal.\n# TYPE mimefence_trap_label_changes_total counter\n")
	fmt.Fprintf(w, "mimefence_trap_label_changes_total{signal=\"canary\"} %d\n", t.CanaryLabelChanges)
	fmt.Fprintf(w, "mimefence_trap_label_changes_total{signal=\"bait\"} %d\n", t.BaitLabelChanges)
	fmt.Fprint(w, "# HELP mimefence_trap_would_flag_total Shadow trap would-flag results by severity.\n# TYPE mimefence_trap_would_flag_total counter\n")
	fmt.Fprintf(w, "mimefence_trap_would_flag_total{severity=\"medium\"} %d\n", t.WouldFlagMedium)
	fmt.Fprintf(w, "mimefence_trap_would_flag_total{severity=\"high\"} %d\n", t.WouldFlagHigh)
	fmt.Fprint(w, "# HELP mimefence_trap_latency_ms Shadow trap probe latency in milliseconds.\n# TYPE mimefence_trap_latency_ms histogram\n")
	cumulative = 0
	for _, b := range t.LatencyBuckets {
		cumulative += b.Count
		le := "+Inf"
		if !math.IsInf(b.UpperBoundMs, 1) {
			le = strconv.FormatFloat(b.UpperBoundMs, 'f', -1, 64)
		}
		fmt.Fprintf(w, "mimefence_trap_latency_ms_bucket{le=%q} %d\n", le, cumulative)
	}
	fmt.Fprintf(w, "mimefence_trap_latency_ms_sum %d\n", t.LatencySumMs)
	fmt.Fprintf(w, "mimefence_trap_latency_ms_count %d\n", t.LatencyCount)
}

var promLabelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func promLabelValue(s string) string {
	return promLabelEscaper.Replace(s)
}
