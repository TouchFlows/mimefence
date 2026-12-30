// Package verdict defines the structured result model returned by the scanner.
package verdict

// SchemaVersion is the version of the verdict JSON contract.
const SchemaVersion = "1"

// Status is the overall result of one scan.
type Status string

const (
	// StatusClean means no findings were produced.
	StatusClean Status = "clean"
	// StatusSuspicious means at least one finding was produced.
	StatusSuspicious Status = "suspicious"
	// StatusUnavailable means the scan could not run. It is never clean.
	StatusUnavailable Status = "unavailable"
)

// Severity describes how strong a finding is.
type Severity string

const (
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
)

// Category groups findings by detection technique.
type Category string

const (
	CategoryHiddenHTML         Category = "hidden-html"
	CategoryHiddenDocument     Category = "hidden-document"
	CategoryUnicodeObfuscation Category = "unicode-obfuscation"
	CategoryInstructionPattern Category = "instruction-pattern"
	CategoryClassifier         Category = "classifier"
	CategoryTrap               Category = "trap"
)

// Location says where in the message or document a finding was seen.
type Location struct {
	Part      string `json:"part,omitempty"`
	FileName  string `json:"file_name,omitempty"`
	MediaType string `json:"media_type,omitempty"`
	Line      int    `json:"line,omitempty"`
	Offset    int    `json:"offset,omitempty"`
	Sheet     string `json:"sheet,omitempty"`
	Slide     int    `json:"slide,omitempty"`
	Page      int    `json:"page,omitempty"`
	Feature   string `json:"feature,omitempty"`
}

// Finding is one explainable observation.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Category Category `json:"category"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Evidence string   `json:"evidence,omitempty"`
	Location Location `json:"location"`
}

// ClassifierSummary reports the optional classifier state for one scan.
type ClassifierSummary struct {
	Status  string             `json:"status"`
	Backend string             `json:"backend,omitempty"`
	Reason  string             `json:"reason,omitempty"`
	Scores  map[string]float64 `json:"scores,omitempty"`
	Chunks  int                `json:"chunks,omitempty"`
	// Origin is an opaque in-process token for the classifier that produced
	// Scores. It is never serialized and never changes a verdict.
	Origin any `json:"-"`
}

// TrapSummary is an observational shadow trap outcome for a standalone
// document scan. It never changes the verdict, findings or score.
type TrapSummary struct {
	Mode          string   `json:"mode"`
	Status        string   `json:"status"`
	Score         int      `json:"score,omitempty"`
	Signals       []string `json:"signals,omitempty"`
	WouldFlag     bool     `json:"would_flag"`
	WouldSeverity Severity `json:"would_severity,omitempty"`
}

// Verdict is the structured result for one message.
type Verdict struct {
	SchemaVersion string             `json:"schema_version"`
	Status        Status             `json:"status"`
	Findings      []Finding          `json:"findings"`
	Scripts       []string           `json:"scripts,omitempty"`
	Classifier    *ClassifierSummary `json:"classifier,omitempty"`
	Trap          *TrapSummary       `json:"trap,omitempty"`
}

// New builds a verdict from findings. No findings means clean; any finding
// means suspicious.
func New(findings []Finding) Verdict {
	if findings == nil {
		findings = []Finding{}
	}
	status := StatusClean
	if len(findings) > 0 {
		status = StatusSuspicious
	}
	return Verdict{
		SchemaVersion: SchemaVersion,
		Status:        status,
		Findings:      findings,
	}
}

// Unavailable builds the verdict used when a scan could not complete.
func Unavailable() Verdict {
	return Verdict{
		SchemaVersion: SchemaVersion,
		Status:        StatusUnavailable,
		Findings:      []Finding{},
	}
}
