// Package telemetry provides safe, structured logging helpers for MIMEFence.
// It never records message bodies or header values; only metadata needed to
// audit a scan decision.
package telemetry

import (
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// AuditFinding is the rule ID, severity and a short redacted evidence excerpt
// of one finding. It lets reports simulate block rules on saved audit logs and
// lets an operator review findings for false positives.
type AuditFinding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// AuditTrap is the shadow trap result attached to a follow-up audit record.
// It never contains message text, canary or bait values.
type AuditTrap struct {
	Mode          string   `json:"mode,omitempty"`
	Status        string   `json:"status,omitempty"`
	Backend       string   `json:"backend,omitempty"`
	Model         string   `json:"model,omitempty"`
	Score         int      `json:"score,omitempty"`
	Signals       []string `json:"signals,omitempty"`
	WouldSeverity string   `json:"would_severity,omitempty"`
	WouldFlag     bool     `json:"would_flag"`
	LatencyMs     int64    `json:"latency_ms,omitempty"`
}

// AuditEvent is one structured record of a Milter scan decision. It contains
// no message body; finding details may include a short redacted evidence
// excerpt around the matched text. Event is empty for the existing scan record
// and "trap" for a follow-up shadow trap record.
type AuditEvent struct {
	Time           string             `json:"time"`
	Event          string             `json:"event,omitempty"`
	QueueID        string             `json:"queue_id,omitempty"`
	External       bool               `json:"external"`
	Smoke          bool               `json:"smoke,omitempty"`
	Mode           string             `json:"mode,omitempty"`
	Recipients     []string           `json:"recipients,omitempty"`
	Scanned        bool               `json:"scanned"`
	Status         string             `json:"status,omitempty"`
	Findings       int                `json:"findings,omitempty"`
	Rules          string             `json:"rules,omitempty"`
	MaxSeverity    string             `json:"max_severity,omitempty"`
	FindingDetails []AuditFinding     `json:"finding_details,omitempty"`
	Scores         map[string]float64 `json:"scores,omitempty"`
	Scripts        []string           `json:"scripts,omitempty"`
	DurationMs     int64              `json:"duration_ms,omitempty"`
	Decision       string             `json:"decision"`
	HeadersAdded   bool               `json:"headers_added,omitempty"`
	Trap           *AuditTrap         `json:"trap,omitempty"`
}

// AuditLogger writes AuditEvent records as JSON lines to an io.Writer.
type AuditLogger struct {
	mu  sync.Mutex
	enc *json.Encoder
	w   io.Writer
}

// NewAuditLogger wraps w. w is not closed by the logger.
func NewAuditLogger(w io.Writer) *AuditLogger {
	l := &AuditLogger{w: w}
	l.enc = json.NewEncoder(w)
	return l
}

// Log writes one event as a single JSON line. It is safe for concurrent use.
func (l *AuditLogger) Log(e AuditEvent) {
	if l == nil {
		return
	}
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = l.enc.Encode(e)
}

// OpenAuditLog opens path for append and returns a logger that owns the file.
func OpenAuditLog(path string) (*AuditLogger, *os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, nil, err
	}
	return NewAuditLogger(f), f, nil
}

// FileLogger writes audit JSON lines to a file and can reopen it, for example
// after log rotation. It is safe for concurrent use.
type FileLogger struct {
	mu   sync.Mutex
	path string
	f    *os.File
	enc  *json.Encoder
}

// OpenAuditFile opens path for append and returns a reopenable file logger.
func OpenAuditFile(path string) (*FileLogger, error) {
	l := &FileLogger{path: path}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *FileLogger) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	l.f = f
	l.enc = json.NewEncoder(f)
	return nil
}

// Log writes one event as a single JSON line.
func (l *FileLogger) Log(e AuditEvent) {
	if l == nil {
		return
	}
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.enc == nil {
		return
	}
	_ = l.enc.Encode(e)
}

// Reopen closes the current file and opens the path again. If the new file
// cannot be opened, the logger stays closed and returns the error.
func (l *FileLogger) Reopen() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		_ = l.f.Close()
		l.f = nil
		l.enc = nil
	}
	return l.open()
}

// Close closes the current file.
func (l *FileLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	l.enc = nil
	return err
}

// maxEvidenceRunes bounds the evidence excerpt stored in an audit event.
const maxEvidenceRunes = 120

// evidenceEmail matches email-like tokens in a finding evidence excerpt.
var evidenceEmail = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

// RedactEvidence collapses whitespace, redacts email-like tokens and caps the
// excerpt at maxEvidenceRunes runes. It keeps the matched words so a reviewer
// can tell a real attack from a false positive.
func RedactEvidence(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = evidenceEmail.ReplaceAllStringFunc(s, redactEmail)
	if utf8.RuneCountInString(s) <= maxEvidenceRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxEvidenceRunes]) + "..."
}

func redactEmail(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return "***"
	}
	return addr[:1] + "***" + addr[at:]
}

// RedactRecipients hides the local part of each address. user@example.org
// becomes u***@example.org; a value with no @ becomes ***.
func RedactRecipients(recipients []string) []string {
	if len(recipients) == 0 {
		return recipients
	}
	out := make([]string, len(recipients))
	for i, rcpt := range recipients {
		at := strings.LastIndexByte(rcpt, '@')
		if at <= 0 {
			out[i] = "***"
			continue
		}
		out[i] = rcpt[:1] + "***" + rcpt[at:]
	}
	return out
}
