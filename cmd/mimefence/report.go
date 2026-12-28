package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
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
	Path          string                `json:"path"`
	Events        int                   `json:"events"`
	Scanned       int                   `json:"scanned"`
	Clean         int                   `json:"clean"`
	Suspicious    int                   `json:"suspicious"`
	Unavailable   int                   `json:"unavailable"`
	Malformed     int                   `json:"malformed"`
	TopRules      []countEntry          `json:"top_rules,omitempty"`
	RuleCounts    []countEntry          `json:"rule_counts,omitempty"`
	ScoreRanges   map[string]scoreRange `json:"score_ranges,omitempty"`
	TopRecipients []countEntry          `json:"top_recipients,omitempty"`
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
	f, err := os.Open(*auditLogFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: report: %v\n", err)
		return 2
	}
	defer f.Close()

	report, err := summarizeAuditLog(f)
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
// score ranges and recipients. Bad lines are skipped and counted.
func summarizeAuditLog(r io.Reader) (auditReport, error) {
	report := auditReport{}
	rules := make(map[string]int)
	ruleCounts := make(map[string]int)
	scoreRanges := make(map[string]scoreRange)
	recipients := make(map[string]int)

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e telemetry.AuditEvent
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			report.Malformed++
			continue
		}
		report.Events++
		if !e.Scanned {
			continue
		}
		report.Scanned++
		ids := splitRules(e.Rules)
		for _, id := range ids {
			ruleCounts[id]++
		}
		for name, score := range e.Scores {
			r, ok := scoreRanges[name]
			if !ok {
				scoreRanges[name] = scoreRange{Count: 1, Min: score, Max: score}
				continue
			}
			r.Count++
			if score < r.Min {
				r.Min = score
			}
			if score > r.Max {
				r.Max = score
			}
			scoreRanges[name] = r
		}
		switch e.Status {
		case string(verdict.StatusClean):
			report.Clean++
		case string(verdict.StatusSuspicious):
			report.Suspicious++
			for _, id := range ids {
				rules[id]++
			}
			for _, rcpt := range e.Recipients {
				if rcpt = strings.TrimSpace(rcpt); rcpt != "" {
					recipients[rcpt]++
				}
			}
		case string(verdict.StatusUnavailable):
			report.Unavailable++
		}
	}
	if err := sc.Err(); err != nil {
		return auditReport{}, err
	}
	report.TopRules = topCounts(rules)
	report.RuleCounts = sortedCounts(ruleCounts, 0)
	if len(scoreRanges) > 0 {
		report.ScoreRanges = scoreRanges
	}
	report.TopRecipients = topCounts(recipients)
	return report, nil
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
