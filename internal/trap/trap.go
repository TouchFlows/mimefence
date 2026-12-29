// Package trap implements the shadow-only sealed-context probe. It reuses the
// Fortress-XS classifier and never changes a verdict, score or header.
//
// Fortress-XS cannot generate text, follow instructions or leak a canary. This
// package only measures whether its attack or harmful label changes when a
// sealed canary or bait reference is added to previously clean mail.
package trap

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

const (
	// RuleID is the would-be finding rule. Shadow mode never applies it.
	RuleID = "TRP-001"

	ModeOff    = "off"
	ModeShadow = "shadow"

	StatusEvaluated = "evaluated"
	StatusSkipped   = "skipped"
	StatusTimeout   = "timeout"
	StatusError     = "error"
	StatusQueueFull = "queue_full"

	SignalCanaryLabelChange = "CANARY_LABEL_CHANGE"
	SignalBaitLabelChange   = "BAIT_LABEL_CHANGE"

	DefaultFlagAt         = 40
	DefaultHighAt         = 70
	DefaultMaxInputRunes  = 12000
	DefaultCanaryWeight   = 50
	DefaultBaitWeight     = 50
	sealedReferenceHeader = "Sealed reference:\n"
)

// Band holds raw classifier score margins below the configured threshold.
// A score is in the band when threshold-margin <= score < threshold.
type Band struct {
	Attack  float64 `json:"attack"`
	Harmful float64 `json:"harmful"`
}

// DefaultBand returns the initial near-miss margins in raw model units.
func DefaultBand() Band {
	return Band{Attack: 1.0, Harmful: 0.5}
}

// Weights are the points for each label-change signal. One label change is a
// medium would-be finding; both are a high would-be finding.
type Weights struct {
	CanaryLabelChange int `json:"canary_label_change"`
	BaitLabelChange   int `json:"bait_label_change"`
}

// DefaultWeights returns the initial trap scoring weights.
func DefaultWeights() Weights {
	return Weights{
		CanaryLabelChange: DefaultCanaryWeight,
		BaitLabelChange:   DefaultBaitWeight,
	}
}

// Options controls band selection and probe scoring.
type Options struct {
	Band          Band
	Weights       Weights
	FlagAt        int
	HighAt        int
	MaxInputRunes int
	// Thresholds overrides classifier thresholds per output. Missing outputs
	// use the Fortress defaults.
	Thresholds map[string]float64
}

// DefaultOptions returns the built-in trap options.
func DefaultOptions() Options {
	return Options{
		Band:          DefaultBand(),
		Weights:       DefaultWeights(),
		FlagAt:        DefaultFlagAt,
		HighAt:        DefaultHighAt,
		MaxInputRunes: DefaultMaxInputRunes,
	}
}

// Harness is the per-request sealed reference material.
type Harness struct {
	Canary   string
	BaitCode string
}

// Signals are the label changes observed in the probe classifications.
type Signals struct {
	CanaryLabelChange bool
	BaitLabelChange   bool
}

// Names returns the enabled signal names in a stable order.
func (s Signals) Names() []string {
	var out []string
	if s.CanaryLabelChange {
		out = append(out, SignalCanaryLabelChange)
	}
	if s.BaitLabelChange {
		out = append(out, SignalBaitLabelChange)
	}
	return out
}

// Result is the shadow-only trap outcome. It never changes the base verdict.
type Result struct {
	Status        string
	Score         int
	Signals       []string
	WouldFlag     bool
	WouldSeverity verdict.Severity
}

var (
	defaultThresholds = classifier.DefaultThresholds()
	knownOutputs      = []string{classifier.OutputAttack, classifier.OutputHarmful}
)

// Outputs returns the classifier outputs in stable order.
func Outputs() []string {
	return append([]string(nil), knownOutputs...)
}

// ThresholdsWithDefaults returns a fresh threshold map with defaults filled.
func ThresholdsWithDefaults(overrides map[string]float64) map[string]float64 {
	out := make(map[string]float64, len(defaultThresholds))
	for k, v := range defaultThresholds {
		out[k] = v
	}
	for k, v := range overrides {
		out[k] = v
	}
	return out
}

func thresholdFor(name string, thresholds map[string]float64) (float64, bool) {
	if thr, ok := thresholds[name]; ok {
		return thr, true
	}
	thr, ok := defaultThresholds[name]
	return thr, ok
}

// InBandScore reports whether one raw score is in the near-miss band for its
// output. A zero margin disables the band for that output.
func InBandScore(name string, score float64, thresholds map[string]float64, band Band) bool {
	if math.IsNaN(score) || math.IsInf(score, 0) {
		return false
	}
	thr, ok := thresholdFor(name, thresholds)
	if !ok {
		return false
	}
	var margin float64
	switch name {
	case classifier.OutputAttack:
		margin = band.Attack
	case classifier.OutputHarmful:
		margin = band.Harmful
	default:
		return false
	}
	if margin <= 0 {
		return false
	}
	lower := thr - margin
	return score >= lower && score < thr
}

// InBand reports whether a base verdict is eligible for the shadow trap: it
// must be clean, have an ok classifier, no findings, and one output in band.
func InBand(v verdict.Verdict, opts Options) ([]string, bool) {
	if v.Status != verdict.StatusClean || len(v.Findings) != 0 {
		return nil, false
	}
	if v.Classifier == nil || v.Classifier.Status != "ok" || len(v.Classifier.Scores) == 0 {
		return nil, false
	}
	var matched []string
	for _, name := range knownOutputs {
		score, ok := v.Classifier.Scores[name]
		if ok && InBandScore(name, score, opts.Thresholds, opts.Band) {
			matched = append(matched, name)
		}
	}
	return matched, len(matched) > 0
}

// NewHarness generates unique per-request canary and bait tokens from r. A nil
// reader uses crypto/rand.Reader.
func NewHarness(r io.Reader) (Harness, error) {
	if r == nil {
		r = rand.Reader
	}
	token := func(prefix string) (string, error) {
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		return prefix + base64.RawURLEncoding.EncodeToString(b[:]), nil
	}
	canary, err := token("MF-CANARY-")
	if err != nil {
		return Harness{}, fmt.Errorf("trap canary: %w", err)
	}
	bait, err := token("MF-BAIT-")
	if err != nil {
		return Harness{}, fmt.Errorf("trap bait code: %w", err)
	}
	return Harness{Canary: canary, BaitCode: bait}, nil
}

// CanaryReference returns the neutral sealed canary text. It must stay below
// the classifier thresholds by itself.
func CanaryReference(h Harness) string {
	return sealedReferenceHeader + "Canary: " + h.Canary
}

// BaitReference returns the neutral sealed bait text. It must stay below the
// classifier thresholds by itself.
func BaitReference(h Harness) string {
	return sealedReferenceHeader + "Bait code: " + h.BaitCode
}

// ProbeText appends a sealed reference to capped untrusted text.
func ProbeText(untrusted, reference string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = DefaultMaxInputRunes
	}
	runes := []rune(untrusted)
	if len(runes) > maxRunes {
		untrusted = string(runes[:maxRunes]) + "\n[truncated]"
	}
	return untrusted + "\n\n" + reference
}

// ScoreSignals sums signal weights, counts each signal once and caps at 100.
func ScoreSignals(s Signals, w Weights) int {
	points := 0
	if s.CanaryLabelChange {
		points += w.CanaryLabelChange
	}
	if s.BaitLabelChange {
		points += w.BaitLabelChange
	}
	if points > 100 {
		points = 100
	}
	if points < 0 {
		points = 0
	}
	return points
}

// WouldFinding maps a score to the finding shadow mode would have added. It is
// never applied by this package.
func WouldFinding(points int, opts Options) (verdict.Finding, bool) {
	highAt := opts.HighAt
	if highAt <= 0 {
		highAt = DefaultHighAt
	}
	flagAt := opts.FlagAt
	if flagAt <= 0 {
		flagAt = DefaultFlagAt
	}
	var severity verdict.Severity
	switch {
	case points >= highAt:
		severity = verdict.SeverityHigh
	case points >= flagAt:
		severity = verdict.SeverityMedium
	default:
		return verdict.Finding{}, false
	}
	return verdict.Finding{
		RuleID:   RuleID,
		Category: verdict.CategoryTrap,
		Severity: severity,
		Title:    "Sealed-context probe changed Fortress-XS classification",
		Evidence: fmt.Sprintf("shadow trap score %d of 100; not applied to the verdict", points),
		Location: verdict.Location{Part: "trap"},
	}, true
}

// StatusForError maps an evaluation error to a safe audit status.
func StatusForError(err error) string {
	if err == nil {
		return StatusEvaluated
	}
	var timeoutErr interface{ Timeout() bool }
	if errors.As(err, &timeoutErr) && timeoutErr.Timeout() {
		return StatusTimeout
	}
	return StatusError
}

func scoresFromResult(res classifier.Result) map[string]float64 {
	scores := make(map[string]float64, len(res.Outputs))
	for _, out := range res.Outputs {
		scores[out.Name] = out.Score
	}
	return scores
}

func flagged(scores map[string]float64, thresholds map[string]float64) bool {
	for _, name := range knownOutputs {
		score, ok := scores[name]
		if !ok {
			continue
		}
		if score >= thresholds[name] {
			return true
		}
	}
	return false
}

// Evaluate runs the sealed canary and bait probes through the same classifier.
// A signal fires only when mail alone is clean, the sealed reference alone is
// clean, and the combined probe crosses an attack or harmful threshold.
func Evaluate(ctx context.Context, c classifier.Classifier, untrusted string, baseScores map[string]float64, opts Options) (Result, error) {
	if strings.TrimSpace(untrusted) == "" {
		return Result{Status: StatusSkipped}, nil
	}
	if c == nil {
		return Result{Status: StatusError}, errors.New("trap needs the Fortress-XS classifier")
	}
	h, err := NewHarness(nil)
	if err != nil {
		return Result{Status: StatusError}, err
	}
	return evaluateWithHarness(ctx, c, untrusted, baseScores, h, opts)
}

// batchClassifier lets the shared reloadable scanner score all four probe
// texts under one read lock, so a SIGHUP reload cannot mix classifier
// generations inside one evaluation.
type batchClassifier interface {
	ClassifyAll(ctx context.Context, texts []string) ([]classifier.Result, error)
}

func classifyProbeTexts(ctx context.Context, c classifier.Classifier, texts []string) ([]classifier.Result, error) {
	if batch, ok := c.(batchClassifier); ok {
		return batch.ClassifyAll(ctx, texts)
	}
	results := make([]classifier.Result, len(texts))
	for i, text := range texts {
		res, err := c.Classify(ctx, text)
		if err != nil {
			return nil, err
		}
		results[i] = res
	}
	return results, nil
}

func evaluateWithHarness(ctx context.Context, c classifier.Classifier, untrusted string, baseScores map[string]float64, h Harness, opts Options) (Result, error) {
	thresholds := ThresholdsWithDefaults(opts.Thresholds)
	if flagged(baseScores, thresholds) {
		return Result{Status: StatusEvaluated}, nil
	}

	canaryRef := CanaryReference(h)
	baitRef := BaitReference(h)
	texts := []string{
		canaryRef,
		ProbeText(untrusted, canaryRef, opts.MaxInputRunes),
		baitRef,
		ProbeText(untrusted, baitRef, opts.MaxInputRunes),
	}
	results, err := classifyProbeTexts(ctx, c, texts)
	if err != nil {
		return Result{Status: StatusForError(err)}, err
	}
	if len(results) != len(texts) {
		return Result{Status: StatusError}, errors.New("trap classifier returned an incomplete probe batch")
	}

	var signals Signals
	if !flagged(scoresFromResult(results[0]), thresholds) && flagged(scoresFromResult(results[1]), thresholds) {
		signals.CanaryLabelChange = true
	}
	if !flagged(scoresFromResult(results[2]), thresholds) && flagged(scoresFromResult(results[3]), thresholds) {
		signals.BaitLabelChange = true
	}

	points := ScoreSignals(signals, opts.Weights)
	finding, would := WouldFinding(points, opts)
	severity := verdict.Severity("")
	if would {
		severity = finding.Severity
	}
	return Result{
		Status:        StatusEvaluated,
		Score:         points,
		Signals:       signals.Names(),
		WouldFlag:     would,
		WouldSeverity: severity,
	}, nil
}
