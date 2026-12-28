package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/TouchFlows/mimefence/internal/telemetry"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

const reportUsage = "usage: mimefence report --audit-log path"

// countEntry is one ranked item in a report.
type countEntry struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// scoreRange is the count and range of one raw classifier score over scanned
// mail that recorded that score.
type scoreRange struct {
	Count int     `json:"count"`
	Min   float64 `json:"min"`
	Max   float64 `json:"max"`
}

// auditReport summarizes an audit log to show the impact of switching from
// shadow mode to an enforcing mode.
type auditReport struct {
	Path                string                           `json:"path"`
	Files               []string                         `json:"files,omitempty"`
	Events              int                              `json:"events"`
	Scanned             int                              `json:"scanned"`
	Clean               int                              `json:"clean"`
	Suspicious          int                              `json:"suspicious"`
	Unavailable         int                              `json:"unavailable"`
	Malformed           int                              `json:"malformed"`
	TopRules            []countEntry                     `json:"top_rules,omitempty"`
	RuleCounts          []countEntry                     `json:"rule_counts,omitempty"`
	ScoreRanges         map[string]scoreRange            `json:"score_ranges,omitempty"`
	ScoreRangesByStatus map[string]map[string]scoreRange `json:"score_ranges_by_status,omitempty"`
	TopRecipients       []countEntry                     `json:"top_recipients,omitempty"`
}

const maxReportItems = 10

func runReport(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	auditLogFlag := fs.String("audit-log", "", "path to the audit log file (JSON lines)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, reportUsage)
		return 2
	}
	if strings.TrimSpace(*auditLogFlag) == "" {
		fmt.Fprintln(stderr, "mimefence: report: --audit-log is required")
		return 2
	}
	report, err := summarizeAuditLogFiles(*auditLogFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: report: %v\n", err)
		return 2
	}
	report.Path = *auditLogFlag

	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		fmt.Fprintf(stderr, "mimefence: report: write report: %v\n", err)
		return 2
	}
	return 0
}

// summarizeAuditLog reads JSON-line audit events and counts statuses, the
// rules behind suspicious mail, rule hits over all scanned mail, raw classifier
// score ranges overall and by status, and recipients. Bad lines are skipped
// and counted.
func summarizeAuditLog(r io.Reader) (auditReport, error) {
	a := newAuditAccumulator()
	if err := a.add(r); err != nil {
		return auditReport{}, err
	}
	return a.report(), nil
}

// auditAccumulator gathers counts across one or more audit log readers.
type auditAccumulator struct {
	events              int
	scanned             int
	clean               int
	suspicious          int
	unavailable         int
	malformed           int
	rules               map[string]int
	ruleCounts          map[string]int
	scoreRanges         map[string]scoreRange
	scoreRangesByStatus map[string]map[string]scoreRange
	recipients          map[string]int
}

func newAuditAccumulator() *auditAccumulator {
	return &auditAccumulator{
		rules:               make(map[string]int),
		ruleCounts:          make(map[string]int),
		scoreRanges:         make(map[string]scoreRange),
		scoreRangesByStatus: make(map[string]map[string]scoreRange),
		recipients:          make(map[string]int),
	}
}

func (a *auditAccumulator) add(r io.Reader) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e telemetry.AuditEvent
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			a.malformed++
			continue
		}
		a.events++
		if !e.Scanned {
			continue
		}
		a.scanned++
		ids := splitRules(e.Rules)
		for _, id := range ids {
			a.ruleCounts[id]++
		}
		addScoreRanges(a.scoreRanges, e.Scores)
		if e.Status != "" && len(e.Scores) > 0 {
			statusRanges := a.scoreRangesByStatus[e.Status]
			if statusRanges == nil {
				statusRanges = make(map[string]scoreRange)
				a.scoreRangesByStatus[e.Status] = statusRanges
			}
			addScoreRanges(statusRanges, e.Scores)
		}
		switch e.Status {
		case string(verdict.StatusClean):
			a.clean++
		case string(verdict.StatusSuspicious):
			a.suspicious++
			for _, id := range ids {
				a.rules[id]++
			}
			for _, rcpt := range e.Recipients {
				if rcpt = strings.TrimSpace(rcpt); rcpt != "" {
					a.recipients[rcpt]++
				}
			}
		case string(verdict.StatusUnavailable):
			a.unavailable++
		}
	}
	return sc.Err()
}

func (a *auditAccumulator) report() auditReport {
	report := auditReport{
		Events:        a.events,
		Scanned:       a.scanned,
		Clean:         a.clean,
		Suspicious:    a.suspicious,
		Unavailable:   a.unavailable,
		Malformed:     a.malformed,
		TopRules:      topCounts(a.rules),
		RuleCounts:    sortedCounts(a.ruleCounts, 0),
		TopRecipients: topCounts(a.recipients),
	}
	if len(a.scoreRanges) > 0 {
		report.ScoreRanges = a.scoreRanges
	}
	if len(a.scoreRangesByStatus) > 0 {
		report.ScoreRangesByStatus = a.scoreRangesByStatus
	}
	return report
}

// summarizeAuditLogFiles reads the active audit log and its rotated siblings
// (name.1, name.2.gz, ...), oldest first. Only numeric rotation suffixes are
// included.
func summarizeAuditLogFiles(active string) (auditReport, error) {
	files, err := auditLogFiles(active)
	if err != nil {
		return auditReport{}, err
	}
	a := newAuditAccumulator()
	for _, path := range files {
		rc, err := openAuditFile(path)
		if err != nil {
			return auditReport{}, fmt.Errorf("%s: %w", path, err)
		}
		addErr := a.add(rc)
		closeErr := rc.Close()
		if addErr != nil {
			return auditReport{}, fmt.Errorf("%s: %w", path, addErr)
		}
		if closeErr != nil {
			return auditReport{}, fmt.Errorf("%s: %w", path, closeErr)
		}
	}
	report := a.report()
	report.Files = files
	return report, nil
}

func auditLogFiles(active string) ([]string, error) {
	dir := filepath.Dir(active)
	base := filepath.Base(active)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	type rotatedFile struct {
		index int
		path  string
	}
	var rotated []rotatedFile
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		index, ok := rotatedAuditIndex(entry.Name(), base)
		if !ok {
			continue
		}
		rotated = append(rotated, rotatedFile{index: index, path: filepath.Join(dir, entry.Name())})
	}
	sort.Slice(rotated, func(i, j int) bool {
		if rotated[i].index != rotated[j].index {
			return rotated[i].index > rotated[j].index
		}
		return rotated[i].path < rotated[j].path
	})
	files := make([]string, 0, len(rotated)+1)
	for _, rf := range rotated {
		files = append(files, rf.path)
	}
	return append(files, active), nil
}

func rotatedAuditIndex(name, base string) (int, bool) {
	prefix := base + "."
	if !strings.HasPrefix(name, prefix) {
		return 0, false
	}
	suffix := strings.TrimPrefix(name, prefix)
	suffix = strings.TrimSuffix(suffix, ".gz")
	if suffix == "" {
		return 0, false
	}
	n, err := strconv.Atoi(suffix)
	if err != nil || n <= 0 || strconv.Itoa(n) != suffix {
		return 0, false
	}
	return n, true
}

func openAuditFile(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(path, ".gz") {
		return f, nil
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &gzipReadCloser{Reader: gz, f: f}, nil
}

type gzipReadCloser struct {
	*gzip.Reader
	f *os.File
}

func (g *gzipReadCloser) Close() error {
	err := g.Reader.Close()
	if ferr := g.f.Close(); err == nil {
		err = ferr
	}
	return err
}

func addScoreRanges(dst map[string]scoreRange, scores map[string]float64) {
	for name, score := range scores {
		r, ok := dst[name]
		if !ok {
			dst[name] = scoreRange{Count: 1, Min: score, Max: score}
			continue
		}
		r.Count++
		if score < r.Min {
			r.Min = score
		}
		if score > r.Max {
			r.Max = score
		}
		dst[name] = r
	}
}

func splitRules(value string) []string {
	var ids []string
	for _, id := range strings.Split(value, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func topCounts(counts map[string]int) []countEntry {
	return sortedCounts(counts, maxReportItems)
}

func sortedCounts(counts map[string]int, limit int) []countEntry {
	out := make([]countEntry, 0, len(counts))
	for key, count := range counts {
		out = append(out, countEntry{Key: key, Count: count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
