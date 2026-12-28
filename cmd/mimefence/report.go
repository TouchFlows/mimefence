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

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/telemetry"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

const reportUsage = "usage: mimefence report --audit-log path [--block-min-severity medium|high] [--block-rules ids]"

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

// reportSimulation shows how many audited suspicious messages would be
// blocked under proposed enforce settings.
type reportSimulation struct {
	MinSeverity     string   `json:"min_severity"`
	BlockRules      []string `json:"block_rules,omitempty"`
	WouldBlock      int      `json:"would_block"`
	UnknownSeverity int      `json:"unknown_severity,omitempty"`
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
	Simulation    *reportSimulation     `json:"simulation,omitempty"`
}

type reportOptions struct {
	simulate    bool
	minSeverity string
	blockRules  []string
}

const maxReportItems = 10

func runReport(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	auditLogFlag := fs.String("audit-log", "", "path to the audit log file (JSON lines)")
	blockMinSeverityFlag := fs.String("block-min-severity", "", "simulate blocking: minimum finding severity that blocks mail: medium or high")
	blockRulesFlag := fs.String("block-rules", "", "simulate blocking: comma-separated rule IDs that block mail; empty allows all rules")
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
	set := make(map[string]bool)
	fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	var opts reportOptions
	if set["block-min-severity"] || set["block-rules"] {
		opts.simulate = true
		opts.minSeverity = "medium"
		if set["block-min-severity"] {
			if *blockMinSeverityFlag != "medium" && *blockMinSeverityFlag != "high" {
				fmt.Fprintf(stderr, "mimefence: report: --block-min-severity must be medium or high, got %q\n", *blockMinSeverityFlag)
				return 2
			}
			opts.minSeverity = *blockMinSeverityFlag
		}
		if set["block-rules"] {
			for _, id := range strings.Split(*blockRulesFlag, ",") {
				if id = strings.TrimSpace(id); id != "" {
					opts.blockRules = append(opts.blockRules, id)
				}
			}
		}
	}
	f, err := os.Open(*auditLogFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: report: %v\n", err)
		return 2
	}
	defer f.Close()

	report, err := summarizeAuditLogWithOptions(f, opts)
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
	return summarizeAuditLogWithOptions(r, reportOptions{})
}

func summarizeAuditLogWithOptions(r io.Reader, opts reportOptions) (auditReport, error) {
	report := auditReport{}
	rules := make(map[string]int)
	ruleCounts := make(map[string]int)
	scoreRanges := make(map[string]scoreRange)
	recipients := make(map[string]int)
	var sim reportSimulation
	if opts.simulate {
		sim = reportSimulation{MinSeverity: opts.minSeverity, BlockRules: opts.blockRules}
	}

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
			if opts.simulate {
				blocked, unknown := wouldBlock(e, opts)
				if blocked {
					sim.WouldBlock++
				}
				if unknown {
					sim.UnknownSeverity++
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
	if opts.simulate {
		report.Simulation = &sim
	}
	return report, nil
}

// wouldBlock reports whether an audit event would be rejected under the
// proposed enforce settings. Events with finding_details use the same
// per-finding block check as the Milter. Legacy events without finding_details
// fall back to max_severity and rules; lines without max_severity count as
// medium for a medium threshold and as unknown for a high threshold instead.
func wouldBlock(e telemetry.AuditEvent, opts reportOptions) (blocked bool, unknown bool) {
	if len(e.FindingDetails) > 0 {
		findings := make([]verdict.Finding, 0, len(e.FindingDetails))
		for _, f := range e.FindingDetails {
			findings = append(findings, verdict.Finding{RuleID: f.RuleID, Severity: verdict.Severity(f.Severity)})
		}
		return policy.ShouldBlock(findings, opts.minSeverity, opts.blockRules), false
	}
	if len(opts.blockRules) > 0 {
		found := false
		for _, id := range strings.Split(e.Rules, ",") {
			id = strings.TrimSpace(id)
			for _, want := range opts.blockRules {
				if id == want {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			return false, false
		}
	}
	sev := strings.ToLower(strings.TrimSpace(e.MaxSeverity))
	switch sev {
	case "high":
		return true, false
	case "medium":
		if opts.minSeverity == "high" {
			return false, false
		}
		return true, false
	case "":
		if opts.minSeverity == "high" {
			return false, true
		}
		return true, false
	default:
		return false, true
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
