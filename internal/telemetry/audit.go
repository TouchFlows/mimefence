// Package telemetry provides safe, structured logging helpers for MIMEFence.
// It never records message bodies or header values; only metadata needed to
// audit a scan decision.
package telemetry

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

// AuditEvent is one structured record of a Milter scan decision. It contains
// no message content.
type AuditEvent struct {
	Time         string   `json:"time"`
	QueueID      string   `json:"queue_id,omitempty"`
	External     bool     `json:"external"`
	Mode         string   `json:"mode,omitempty"`
	Recipients   []string `json:"recipients,omitempty"`
	Scanned      bool     `json:"scanned"`
	Status       string   `json:"status,omitempty"`
	Findings     int      `json:"findings,omitempty"`
	Rules        string   `json:"rules,omitempty"`
	DurationMs   int64    `json:"duration_ms,omitempty"`
	Action       string   `json:"action"`
	HeadersAdded bool     `json:"headers_added,omitempty"`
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
