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
	"time"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/telemetry"
	"github.com/TouchFlows/mimefence/internal/trap"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

const reportUsage = "usage: mimefence report --audit-log path [--config path] [--near-miss] [--recent-suspicious] [--exclude-smoke] [--since time] [--until time] [--compare-since time] [--compare-until time] [--block-min-severity medium|high] [--block-rules ids] [--candidate-block-rules ids]..."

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

// reportThreshold is one severity threshold in the simulation sweep.
type reportThreshold struct {
	MinSeverity     string       `json:"min_severity"`
	WouldBlock      int          `json:"would_block"`
	WouldBlockRules []countEntry `json:"would_block_rules,omitempty"`
	UnknownSeverity int          `json:"unknown_severity,omitempty"`
}

// reportCandidateThreshold is one threshold result for a candidate block rule
// set. ExtraWouldBlock counts messages this set blocks that the selected
// settings do not block at the same threshold.
type reportCandidateThreshold struct {
	MinSeverity     string `json:"min_severity"`
	WouldBlock      int    `json:"would_block"`
	ExtraWouldBlock int    `json:"extra_would_block"`
}

// reportCandidateRules is the impact of one candidate block rule set.
type reportCandidateRules struct {
	BlockRules []string                   `json:"block_rules"`
	Thresholds []reportCandidateThreshold `json:"thresholds"`
}

// reportDailyBlock is the block trend for one UTC day. Rejected counts audit
// decisions of reject; WouldBlock counts simulated blocks under the selected
// settings.
type reportDailyBlock struct {
	Date       string `json:"date"`
	Suspicious int    `json:"suspicious"`
	WouldBlock int    `json:"would_block"`
	Rejected   int    `json:"rejected"`
}

// reportSimulation shows how many audited suspicious messages would be
// blocked under proposed enforce settings. The top-level counts use the
// selected threshold; ThresholdSweep always shows medium and high with the
// same block rule filter. CandidateBlockRules compares alternate rule sets
// with that sweep.
type reportSimulation struct {
	MinSeverity         string                 `json:"min_severity"`
	BlockRules          []string               `json:"block_rules,omitempty"`
	WouldBlock          int                    `json:"would_block"`
	WouldBlockRules     []countEntry           `json:"would_block_rules,omitempty"`
	UnknownSeverity     int                    `json:"unknown_severity,omitempty"`
	ThresholdSweep      []reportThreshold      `json:"threshold_sweep,omitempty"`
	CandidateBlockRules []reportCandidateRules `json:"candidate_block_rules,omitempty"`
	DailyBlockTrend     []reportDailyBlock     `json:"daily_block_trend,omitempty"`
}

// reportFinding is one finding in a recent suspicious audit event, with its
// redacted evidence excerpt.
type reportFinding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// reportSuspiciousEvent is a suspicious audit event with redacted evidence for
// false-positive review. RecentSuspicious lists the newest such events first.
type reportSuspiciousEvent struct {
	Time     string          `json:"time,omitempty"`
	QueueID  string          `json:"queue_id,omitempty"`
	Rules    string          `json:"rules,omitempty"`
	Decision string          `json:"decision,omitempty"`
	Findings []reportFinding `json:"findings,omitempty"`
}

// reportNearMissOutput is the near-miss band volume for one classifier output.
// The clean share counts clean scanned mail; the all share counts all scanned
// mail. Shares are fractions from 0 to 1, or 0 when the denominator is 0.
type reportNearMissOutput struct {
	Output      string  `json:"output"`
	CleanInBand int     `json:"clean_in_band"`
	CleanScored int     `json:"clean_scored"`
	CleanShare  float64 `json:"clean_share"`
	AllInBand   int     `json:"all_in_band"`
	AllScored   int     `json:"all_scored"`
	AllShare    float64 `json:"all_share"`
}

// reportNearMissMessage is one message whose attack score falls in the
// near-miss band. Time, queue ID and status match the audit record.
type reportNearMissMessage struct {
	Time        string  `json:"time,omitempty"`
	QueueID     string  `json:"queue_id,omitempty"`
	Status      string  `json:"status,omitempty"`
	Findings    int     `json:"findings"`
	AttackScore float64 `json:"attack_score"`
}

// reportNearMiss shows how many scanned audit records fall in the trap band.
// It needs only existing audit scores and config margins.
type reportNearMiss struct {
	AttackMargin   float64                 `json:"attack_margin"`
	HarmfulMargin  float64                 `json:"harmful_margin"`
	Thresholds     map[string]float64      `json:"thresholds"`
	Outputs        []reportNearMissOutput  `json:"outputs"`
	AttackMessages []reportNearMissMessage `json:"attack_messages,omitempty"`
}

// auditReport summarizes an audit log to show the impact of switching from
// shadow mode to an enforcing mode.
type auditReport struct {
	Path                string                           `json:"path"`
	Files               []string                         `json:"files,omitempty"`
	Comparison          *auditReport                     `json:"comparison,omitempty"`
	Events              int                              `json:"events"`
	Scanned             int                              `json:"scanned"`
	Clean               int                              `json:"clean"`
	Suspicious          int                              `json:"suspicious"`
	Unavailable         int                              `json:"unavailable"`
	Malformed           int                              `json:"malformed"`
	ExcludedSmoke       int                              `json:"excluded_smoke,omitempty"`
	EmptyRuleIDFindings int                              `json:"empty_rule_id_findings"`
	TopRules            []countEntry                     `json:"top_rules,omitempty"`
	RuleCounts          []countEntry                     `json:"rule_counts,omitempty"`
	ScriptCounts        []countEntry                     `json:"script_counts,omitempty"`
	ScoreRanges         map[string]scoreRange            `json:"score_ranges,omitempty"`
	ScoreRangesByStatus map[string]map[string]scoreRange `json:"score_ranges_by_status,omitempty"`
	TopRecipients       []countEntry                     `json:"top_recipients,omitempty"`
	RecentSuspicious    []reportSuspiciousEvent          `json:"recent_suspicious,omitempty"`
	Simulation          *reportSimulation                `json:"simulation,omitempty"`
	NearMiss            *reportNearMiss                  `json:"near_miss,omitempty"`
}

type reportOptions struct {
	simulate            bool
	minSeverity         string
	blockRules          []string
	candidateBlockRules [][]string
	since               time.Time
	until               time.Time
	compareSince        time.Time
	compareUntil        time.Time
	nearMiss            bool
	recentSuspicious    bool
	excludeSmoke        bool
	thresholds          map[string]float64
	band                trap.Band
}

// simulationThresholds is the fixed order of the threshold sweep.
var simulationThresholds = []string{"medium", "high"}

// simulationTally collects simulation counts for one threshold.
type simulationTally struct {
	wouldBlock int
	unknown    int
	blockRules map[string]int
}

// candidateThresholdTally collects counts for one candidate at one threshold.
type candidateThresholdTally struct {
	wouldBlock int
	extra      int
}

// candidateTally collects simulation counts for one candidate rule set.
type candidateTally struct {
	blockRules []string
	sweep      map[string]*candidateThresholdTally
}

// multiStringFlag collects a repeatable string flag.
type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, "; ") }

func (m *multiStringFlag) Set(value string) error {
	*m = append(*m, value)
	return nil
}

const maxReportItems = 10

func runReport(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	auditLogFlag := fs.String("audit-log", "", "path to the audit log file (JSON lines)")
	configFlag := fs.String("config", "", "path to JSON config for near-miss thresholds and margins")
	nearMissFlag := fs.Bool("near-miss", false, "include near-miss band volume from existing audit scores")
	recentSuspiciousFlag := fs.Bool("recent-suspicious", false, "include recent suspicious events with redacted evidence for false-positive review")
	excludeSmokeFlag := fs.Bool("exclude-smoke", false, "exclude audit events tagged as smoke tests")
	sinceFlag := fs.String("since", "", "include events at or after this time (RFC3339 or YYYY-MM-DD UTC)")
	untilFlag := fs.String("until", "", "include events at or before this time (RFC3339 or YYYY-MM-DD UTC, end of day)")
	compareSinceFlag := fs.String("compare-since", "", "include comparison events at or after this time (RFC3339 or YYYY-MM-DD UTC)")
	compareUntilFlag := fs.String("compare-until", "", "include comparison events at or before this time (RFC3339 or YYYY-MM-DD UTC, end of day)")
	blockMinSeverityFlag := fs.String("block-min-severity", "", "simulate blocking: selected minimum finding severity (medium or high); threshold_sweep always covers both")
	blockRulesFlag := fs.String("block-rules", "", "simulate blocking: comma-separated rule IDs applied to the selected threshold and threshold_sweep; empty allows all rules")
	var candidateRulesFlag multiStringFlag
	fs.Var(&candidateRulesFlag, "candidate-block-rules", "simulate blocking: candidate block rule IDs to compare at medium and high; repeat for several sets (empty allows all rules)")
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
	if set["near-miss"] {
		opts.nearMiss = *nearMissFlag
	}
	if set["recent-suspicious"] {
		opts.recentSuspicious = *recentSuspiciousFlag
	}
	if set["exclude-smoke"] {
		opts.excludeSmoke = *excludeSmokeFlag
	}
	cfg, err := loadConfig(*configFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: report: %v\n", err)
		return 2
	}
	opts.thresholds = cfg.Classifier.Thresholds
	opts.band = cfg.Trap.Band
	if set["since"] {
		t, err := parseReportTime(*sinceFlag, false)
		if err != nil {
			fmt.Fprintf(stderr, "mimefence: report: --since: %v\n", err)
			return 2
		}
		opts.since = t
	}
	if set["until"] {
		t, err := parseReportTime(*untilFlag, true)
		if err != nil {
			fmt.Fprintf(stderr, "mimefence: report: --until: %v\n", err)
			return 2
		}
		opts.until = t
	}
	if !opts.since.IsZero() && !opts.until.IsZero() && opts.since.After(opts.until) {
		fmt.Fprintln(stderr, "mimefence: report: --since must not be after --until")
		return 2
	}
	if set["compare-since"] {
		t, err := parseReportTime(*compareSinceFlag, false)
		if err != nil {
			fmt.Fprintf(stderr, "mimefence: report: --compare-since: %v\n", err)
			return 2
		}
		opts.compareSince = t
	}
	if set["compare-until"] {
		t, err := parseReportTime(*compareUntilFlag, true)
		if err != nil {
			fmt.Fprintf(stderr, "mimefence: report: --compare-until: %v\n", err)
			return 2
		}
		opts.compareUntil = t
	}
	if !opts.compareSince.IsZero() && !opts.compareUntil.IsZero() && opts.compareSince.After(opts.compareUntil) {
		fmt.Fprintln(stderr, "mimefence: report: --compare-since must not be after --compare-until")
		return 2
	}
	if set["block-min-severity"] || set["block-rules"] || len(candidateRulesFlag) > 0 {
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
			opts.blockRules = splitRules(*blockRulesFlag)
			warnRuleIDProblems(stderr, "report: --block-rules", opts.blockRules)
		}
		for _, value := range candidateRulesFlag {
			rules := splitRules(value)
			opts.candidateBlockRules = append(opts.candidateBlockRules, rules)
			warnRuleIDProblems(stderr, "report: --candidate-block-rules", rules)
		}
	}
	report, err := summarizeAuditLogFiles(*auditLogFlag, opts)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: report: %v\n", err)
		return 2
	}
	report.Path = *auditLogFlag
	if opts.hasCompareFilter() {
		compareOpts := opts
		compareOpts.since = opts.compareSince
		compareOpts.until = opts.compareUntil
		compareOpts.compareSince = time.Time{}
		compareOpts.compareUntil = time.Time{}
		comparison, err := summarizeAuditLogFiles(*auditLogFlag, compareOpts)
		if err != nil {
			fmt.Fprintf(stderr, "mimefence: report: %v\n", err)
			return 2
		}
		comparison.Path = *auditLogFlag
		comparison.Files = nil
		report.Comparison = &comparison
	}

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
	a := newAuditAccumulator(opts)
	if err := a.add(r); err != nil {
		return auditReport{}, err
	}
	return a.report(), nil
}

type nearMissTally struct {
	cleanInBand int
	cleanScored int
	allInBand   int
	allScored   int
}

// auditAccumulator gathers counts across one or more audit log readers.
type auditAccumulator struct {
	opts                reportOptions
	events              int
	scanned             int
	clean               int
	suspicious          int
	unavailable         int
	malformed           int
	excludedSmoke       int
	emptyRuleIDFindings int
	rules               map[string]int
	ruleCounts          map[string]int
	scripts             map[string]int
	scoreRanges         map[string]scoreRange
	scoreRangesByStatus map[string]map[string]scoreRange
	recipients          map[string]int
	recentSuspicious    []reportSuspiciousEvent
	simulation          reportSimulation
	blockRules          map[string]int
	sweep               map[string]*simulationTally
	candidates          []*candidateTally
	daily               map[string]*reportDailyBlock
	nearMiss            map[string]*nearMissTally
	nearMissAttack      []reportNearMissMessage
}

func newAuditAccumulator(opts reportOptions) *auditAccumulator {
	a := &auditAccumulator{
		opts:                opts,
		rules:               make(map[string]int),
		ruleCounts:          make(map[string]int),
		scripts:             make(map[string]int),
		scoreRanges:         make(map[string]scoreRange),
		scoreRangesByStatus: make(map[string]map[string]scoreRange),
		recipients:          make(map[string]int),
		blockRules:          make(map[string]int),
		sweep:               make(map[string]*simulationTally, len(simulationThresholds)),
	}
	if opts.nearMiss {
		a.nearMiss = make(map[string]*nearMissTally, len(trap.Outputs()))
		for _, name := range trap.Outputs() {
			a.nearMiss[name] = &nearMissTally{}
		}
	}
	if opts.simulate {
		a.simulation = reportSimulation{MinSeverity: opts.minSeverity, BlockRules: opts.blockRules}
		a.daily = make(map[string]*reportDailyBlock)
		for _, min := range simulationThresholds {
			a.sweep[min] = &simulationTally{blockRules: make(map[string]int)}
		}
		for _, rules := range opts.candidateBlockRules {
			candidate := &candidateTally{
				blockRules: rules,
				sweep:      make(map[string]*candidateThresholdTally, len(simulationThresholds)),
			}
			for _, min := range simulationThresholds {
				candidate.sweep[min] = &candidateThresholdTally{}
			}
			a.candidates = append(a.candidates, candidate)
		}
	}
	return a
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
		if e.Event != "" && e.Event != "scan" {
			continue
		}
		var eventTime time.Time
		var hasTime bool
		if a.opts.hasTimeFilter() || a.opts.simulate {
			eventTime, hasTime = parseAuditEventTime(e.Time)
		}
		if a.opts.hasTimeFilter() {
			if !hasTime || (!a.opts.since.IsZero() && eventTime.Before(a.opts.since)) || (!a.opts.until.IsZero() && eventTime.After(a.opts.until)) {
				continue
			}
		}
		if a.opts.excludeSmoke && e.Smoke {
			a.excludedSmoke++
			continue
		}
		a.events++
		if !e.Scanned {
			continue
		}
		a.scanned++
		for _, f := range e.FindingDetails {
			if strings.TrimSpace(f.RuleID) == "" {
				a.emptyRuleIDFindings++
			}
		}
		ids := splitRules(e.Rules)
		for _, id := range ids {
			a.ruleCounts[id]++
		}
		for _, script := range e.Scripts {
			if script != "" {
				a.scripts[script]++
			}
		}
		addScoreRanges(a.scoreRanges, e.Scores)
		if a.nearMiss != nil {
			for _, name := range trap.Outputs() {
				score, ok := e.Scores[name]
				if !ok {
					continue
				}
				tally := a.nearMiss[name]
				tally.allScored++
				if e.Status == string(verdict.StatusClean) {
					tally.cleanScored++
				}
				if trap.InBandScore(name, score, a.opts.thresholds, a.opts.band) {
					tally.allInBand++
					if e.Status == string(verdict.StatusClean) {
						tally.cleanInBand++
					}
					if name == "attack" {
						a.nearMissAttack = append(a.nearMissAttack, reportNearMissMessage{
							Time:        e.Time,
							QueueID:     e.QueueID,
							Status:      e.Status,
							Findings:    e.Findings,
							AttackScore: score,
						})
					}
				}
			}
		}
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
			if a.opts.recentSuspicious {
				if event := suspiciousEventEvidence(e); len(event.Findings) > 0 {
					a.recentSuspicious = append(a.recentSuspicious, event)
					if len(a.recentSuspicious) > maxReportItems {
						a.recentSuspicious = a.recentSuspicious[len(a.recentSuspicious)-maxReportItems:]
					}
				}
			}
			var day *reportDailyBlock
			if hasTime && a.opts.simulate {
				key := eventTime.UTC().Format("2006-01-02")
				day = a.daily[key]
				if day == nil {
					day = &reportDailyBlock{Date: key}
					a.daily[key] = day
				}
				day.Suspicious++
				if e.Decision == policy.DecisionReject {
					day.Rejected++
				}
			}
			for _, id := range ids {
				a.rules[id]++
			}
			for _, rcpt := range e.Recipients {
				if rcpt = strings.TrimSpace(rcpt); rcpt != "" {
					a.recipients[rcpt]++
				}
			}
			if a.opts.simulate {
				blocked, unknown, blockRules := wouldBlock(e, a.opts)
				if blocked {
					a.simulation.WouldBlock++
					if day != nil {
						day.WouldBlock++
					}
					for _, id := range blockRules {
						a.blockRules[id]++
					}
				}
				if unknown {
					a.simulation.UnknownSeverity++
				}
				for _, min := range simulationThresholds {
					tally := a.sweep[min]
					opts := a.opts
					opts.minSeverity = min
					blocked, unknown, blockRules := wouldBlock(e, opts)
					if blocked {
						tally.wouldBlock++
						for _, id := range blockRules {
							tally.blockRules[id]++
						}
					}
					if unknown {
						tally.unknown++
					}
					for _, candidate := range a.candidates {
						opts := opts
						opts.blockRules = candidate.blockRules
						candidateBlocked, _, _ := wouldBlock(e, opts)
						if !candidateBlocked {
							continue
						}
						candTally := candidate.sweep[min]
						candTally.wouldBlock++
						if !blocked {
							candTally.extra++
						}
					}
				}
			}
		case string(verdict.StatusUnavailable):
			a.unavailable++
		}
	}
	return sc.Err()
}

// suspiciousEventEvidence returns the findings of a suspicious audit event that
// carry evidence. It redacts again so unredacted legacy lines are also safe.
func suspiciousEventEvidence(e telemetry.AuditEvent) reportSuspiciousEvent {
	event := reportSuspiciousEvent{
		Time:     e.Time,
		QueueID:  e.QueueID,
		Rules:    e.Rules,
		Decision: e.Decision,
	}
	for _, f := range e.FindingDetails {
		evidence := telemetry.RedactEvidence(f.Evidence)
		if evidence == "" {
			continue
		}
		event.Findings = append(event.Findings, reportFinding{
			RuleID:   f.RuleID,
			Severity: f.Severity,
			Evidence: evidence,
		})
	}
	return event
}

func (a *auditAccumulator) report() auditReport {
	report := auditReport{
		Events:              a.events,
		Scanned:             a.scanned,
		Clean:               a.clean,
		Suspicious:          a.suspicious,
		Unavailable:         a.unavailable,
		Malformed:           a.malformed,
		ExcludedSmoke:       a.excludedSmoke,
		EmptyRuleIDFindings: a.emptyRuleIDFindings,
		TopRules:            topCounts(a.rules),
		RuleCounts:          sortedCounts(a.ruleCounts, 0),
		ScriptCounts:        sortedCounts(a.scripts, 0),
		TopRecipients:       topCounts(a.recipients),
	}
	if len(a.scoreRanges) > 0 {
		report.ScoreRanges = a.scoreRanges
	}
	if len(a.scoreRangesByStatus) > 0 {
		report.ScoreRangesByStatus = a.scoreRangesByStatus
	}
	if len(a.recentSuspicious) > 0 {
		recent := make([]reportSuspiciousEvent, len(a.recentSuspicious))
		for i, event := range a.recentSuspicious {
			recent[len(a.recentSuspicious)-1-i] = event
		}
		report.RecentSuspicious = recent
	}
	if a.opts.simulate {
		sim := a.simulation
		sim.WouldBlockRules = topCounts(a.blockRules)
		for _, min := range simulationThresholds {
			tally := a.sweep[min]
			sim.ThresholdSweep = append(sim.ThresholdSweep, reportThreshold{
				MinSeverity:     min,
				WouldBlock:      tally.wouldBlock,
				WouldBlockRules: topCounts(tally.blockRules),
				UnknownSeverity: tally.unknown,
			})
		}
		for _, candidate := range a.candidates {
			impact := reportCandidateRules{BlockRules: append([]string{}, candidate.blockRules...)}
			for _, min := range simulationThresholds {
				tally := candidate.sweep[min]
				impact.Thresholds = append(impact.Thresholds, reportCandidateThreshold{
					MinSeverity:     min,
					WouldBlock:      tally.wouldBlock,
					ExtraWouldBlock: tally.extra,
				})
			}
			sim.CandidateBlockRules = append(sim.CandidateBlockRules, impact)
		}
		if len(a.daily) > 0 {
			dates := make([]string, 0, len(a.daily))
			for date := range a.daily {
				dates = append(dates, date)
			}
			sort.Strings(dates)
			for _, date := range dates {
				sim.DailyBlockTrend = append(sim.DailyBlockTrend, *a.daily[date])
			}
		}
		report.Simulation = &sim
	}
	if a.opts.nearMiss {
		nm := &reportNearMiss{
			AttackMargin:  a.opts.band.Attack,
			HarmfulMargin: a.opts.band.Harmful,
			Thresholds:    trap.ThresholdsWithDefaults(a.opts.thresholds),
		}
		for _, name := range trap.Outputs() {
			tally := a.nearMiss[name]
			nm.Outputs = append(nm.Outputs, reportNearMissOutput{
				Output:      name,
				CleanInBand: tally.cleanInBand,
				CleanScored: tally.cleanScored,
				CleanShare:  share(tally.cleanInBand, tally.cleanScored),
				AllInBand:   tally.allInBand,
				AllScored:   tally.allScored,
				AllShare:    share(tally.allInBand, tally.allScored),
			})
		}
		nm.AttackMessages = a.nearMissAttack
		report.NearMiss = nm
	}
	return report
}

func share(part, total int) float64 {
	if total <= 0 {
		return 0
	}
	return float64(part) / float64(total)
}

// summarizeAuditLogFiles reads the active audit log and its rotated siblings
// (name.1, name.2.gz, ...), oldest first. Only numeric rotation suffixes are
// included.
func summarizeAuditLogFiles(active string, opts reportOptions) (auditReport, error) {
	files, err := auditLogFiles(active)
	if err != nil {
		return auditReport{}, err
	}
	a := newAuditAccumulator(opts)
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

// wouldBlock reports whether an audit event would be rejected under the
// proposed enforce settings, and which rule IDs drive the block. Events with
// finding_details use the same per-finding block check as the Milter; findings
// with an empty rule ID can block but add no rule ID. Legacy
// events without finding_details fall back to max_severity and rules; lines
// without max_severity count as medium for a medium threshold and as unknown
// for a high threshold instead.
func wouldBlock(e telemetry.AuditEvent, opts reportOptions) (blocked bool, unknown bool, blockRules []string) {
	if len(e.FindingDetails) > 0 {
		findings := make([]verdict.Finding, 0, len(e.FindingDetails))
		for _, f := range e.FindingDetails {
			findings = append(findings, verdict.Finding{RuleID: f.RuleID, Severity: verdict.Severity(f.Severity)})
		}
		// Match ShouldBlock so mail with an empty rule ID still counts as
		// blocked; BlockingRuleIDs lists only the named rules that drive it.
		return policy.ShouldBlock(findings, opts.minSeverity, opts.blockRules), false,
			policy.BlockingRuleIDs(findings, opts.minSeverity, opts.blockRules)
	}
	ids := splitRules(e.Rules)
	if len(opts.blockRules) > 0 {
		allowed := make(map[string]bool, len(opts.blockRules))
		for _, want := range opts.blockRules {
			allowed[want] = true
		}
		matched := make([]string, 0, len(ids))
		for _, id := range ids {
			if allowed[id] {
				matched = append(matched, id)
			}
		}
		if len(matched) == 0 {
			return false, false, nil
		}
		ids = matched
	}
	sev := strings.ToLower(strings.TrimSpace(e.MaxSeverity))
	switch sev {
	case "high":
		return true, false, uniqueStrings(ids)
	case "medium":
		if opts.minSeverity == "high" {
			return false, false, nil
		}
		return true, false, uniqueStrings(ids)
	case "":
		if opts.minSeverity == "high" {
			return false, true, nil
		}
		return true, false, uniqueStrings(ids)
	default:
		return false, true, nil
	}
}

func (o reportOptions) hasTimeFilter() bool {
	return !o.since.IsZero() || !o.until.IsZero()
}

func (o reportOptions) hasCompareFilter() bool {
	return !o.compareSince.IsZero() || !o.compareUntil.IsZero()
}

func parseAuditEventTime(value string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(value))
	return t, err == nil
}

func parseReportTime(value string, endOfDay bool) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, fmt.Errorf("must not be empty")
	}
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t, nil
	}
	t, err := time.Parse("2006-01-02", value)
	if err != nil {
		return time.Time{}, fmt.Errorf("must be RFC3339 or YYYY-MM-DD, got %q", value)
	}
	if endOfDay {
		t = time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 999999999, time.UTC)
	}
	return t, nil
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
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
