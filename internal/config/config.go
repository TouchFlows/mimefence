// Package config loads MIMEFence JSON configuration.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/message"
	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/trap"
)

// Config is the top-level JSON configuration. Warnings holds non-fatal
// validation warnings found while parsing.
type Config struct {
	Classifier ClassifierConfig `json:"classifier"`
	Milter     MilterConfig     `json:"milter"`
	Document   DocumentConfig   `json:"document"`
	Trap       TrapConfig       `json:"trap"`
	Warnings   []string         `json:"-"`
}

// DocumentConfig holds the per-document scan limits. Defaults match the
// existing email attachment limits. Zero values use the defaults; negative
// values are rejected. MaxPdfMinFontSize is fixed at 1.0 pt by design.
type DocumentConfig struct {
	MaxFileBytes      int    `json:"max_file_bytes"`
	MaxDepth          int    `json:"max_depth"`
	MaxEntries        int    `json:"max_entries"`
	MaxEntryBytes     int    `json:"max_entry_bytes"`
	MaxTotalBytes     int    `json:"max_total_bytes"`
	MaxTextBytes      int    `json:"max_text_bytes"`
	MaxXMLPartBytes   int    `json:"max_xml_part_bytes"`
	MaxPDFStreams     int    `json:"max_pdf_streams"`
	MaxPDFStreamBytes int    `json:"max_pdf_stream_bytes"`
	MaxPDFTotalBytes  int    `json:"max_pdf_total_bytes"`
	ScanTimeout       string `json:"scan_timeout"`
}

// DefaultDocumentConfig returns the document limits. They equal the existing
// email attachment limits.
func DefaultDocumentConfig() DocumentConfig {
	return DocumentConfig{
		MaxFileBytes:      message.MaxPDFPartBytes,
		MaxDepth:          message.MaxArchiveDepth,
		MaxEntries:        message.MaxArchiveEntries,
		MaxEntryBytes:     message.MaxArchiveEntryBytes,
		MaxTotalBytes:     message.MaxArchiveTotalBytes,
		MaxTextBytes:      message.MaxArchiveTotalBytes,
		MaxXMLPartBytes:   message.MaxArchiveEntryBytes,
		MaxPDFStreams:     message.MaxPDFStreams,
		MaxPDFStreamBytes: message.MaxPDFStreamBytes,
		MaxPDFTotalBytes:  message.MaxPDFTotalBytes,
		ScanTimeout:       "30s",
	}
}

// TrapConfig configures the shadow-only sealed-context probe. Mode is off or
// shadow. It reuses the Fortress-XS classifier and needs no other host,
// endpoint, provider or model.
type TrapConfig struct {
	Mode          string       `json:"mode"`
	Timeout       string       `json:"timeout"`
	MaxInputChars int          `json:"max_input_chars"`
	Workers       int          `json:"workers"`
	QueueSize     int          `json:"queue_size"`
	Band          trap.Band    `json:"band"`
	Weights       trap.Weights `json:"weights"`
	FlagAt        int          `json:"flag_at"`
	HighAt        int          `json:"high_at"`
}

// RecipientPolicy maps a recipient pattern to a mode and optional block overrides.
type RecipientPolicy struct {
	Match            string   `json:"match"`
	Mode             string   `json:"mode"`
	BlockMinSeverity string   `json:"block_min_severity"`
	BlockRules       []string `json:"block_rules"`
}

// MilterConfig configures the Postfix Milter adapter. Mode is shadow, enforce or quarantine.
// ScanTimeout is a duration string that bounds one whole scan. ReadTimeout
// bounds one Milter packet, WriteTimeout bounds one Milter response, and
// IdleTimeout bounds the wait for the next packet.
type MilterConfig struct {
	Socket                string            `json:"socket"`
	Mode                  string            `json:"mode"`
	DeepDocuments         bool              `json:"deep_documents"`
	RecipientPolicies     []RecipientPolicy `json:"recipient_policies"`
	ScanTimeout           string            `json:"scan_timeout"`
	ReadTimeout           string            `json:"read_timeout"`
	WriteTimeout          string            `json:"write_timeout"`
	IdleTimeout           string            `json:"idle_timeout"`
	MaxMessageBytes       int               `json:"max_message_bytes"`
	MaxConnections        int               `json:"max_connections"`
	ConnectionTimeout     string            `json:"connection_timeout"`
	UnavailableAction     string            `json:"unavailable_action"`
	AuditLog              string            `json:"audit_log"`
	AuditRedactRecipients bool              `json:"audit_redact_recipients"`
	MetricsAddr           string            `json:"metrics_addr"`
	BlockMinSeverity      string            `json:"block_min_severity"`
	BlockRules            []string          `json:"block_rules"`
}

// ClassifierConfig configures the optional classifier backend, limits and
// thresholds. Timeout and TotalTimeout are duration strings. Threads 0 uses
// the model runtime default.
type ClassifierConfig struct {
	Backend      string             `json:"backend"`
	Model        string             `json:"model"`
	Tokenizer    string             `json:"tokenizer"`
	Threads      int                `json:"threads"`
	Timeout      string             `json:"timeout"`
	TotalTimeout string             `json:"total_timeout"`
	Thresholds   map[string]float64 `json:"thresholds"`
}

// Default returns the built-in configuration with Fortress-XS calibrated
// thresholds and the classifier disabled.
func Default() Config {
	return Config{
		Classifier: ClassifierConfig{
			Backend:      "off",
			Timeout:      "2s",
			TotalTimeout: "30s",
			Thresholds:   classifier.DefaultThresholds(),
		},
		Document: DefaultDocumentConfig(),
		Milter: MilterConfig{
			Socket:            "/var/spool/postfix/mimefence/mimefence.sock",
			Mode:              policy.ModeShadow,
			ScanTimeout:       "30s",
			ReadTimeout:       "5s",
			WriteTimeout:      "5s",
			IdleTimeout:       "5m",
			MaxMessageBytes:   policy.DefaultMilterMaxMessageBytes,
			MaxConnections:    policy.DefaultMilterMaxConnections,
			ConnectionTimeout: "2m",
			UnavailableAction: "continue",
			BlockMinSeverity:  "medium",
			DeepDocuments:     false,
		},
		Trap: TrapConfig{
			Mode:          trap.ModeOff,
			Timeout:       "3s",
			MaxInputChars: trap.DefaultMaxInputRunes,
			Workers:       1,
			QueueSize:     32,
			Band:          trap.DefaultBand(),
			Weights:       trap.DefaultWeights(),
			FlagAt:        trap.DefaultFlagAt,
			HighAt:        trap.DefaultHighAt,
		},
	}
}

// Load reads and validates a JSON configuration file.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse parses JSON configuration, rejects unknown fields and outputs, and
// keeps Fortress defaults for missing thresholds.
func Parse(data []byte) (Config, error) {
	cfg := Default()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return Config{}, errors.New("parse config: multiple JSON values")
		}
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Classifier.Backend == "" {
		cfg.Classifier.Backend = "off"
	}
	if cfg.Classifier.Thresholds == nil {
		cfg.Classifier.Thresholds = classifier.DefaultThresholds()
	}
	defaults := classifier.DefaultThresholds()
	for name := range cfg.Classifier.Thresholds {
		if _, ok := defaults[name]; !ok {
			return Config{}, fmt.Errorf("unknown classifier threshold output %q", name)
		}
	}
	if cfg.Classifier.Threads < 0 {
		return Config{}, fmt.Errorf("classifier threads must be >= 0, got %d", cfg.Classifier.Threads)
	}
	for _, field := range []struct {
		name  string
		value string
	}{
		{"timeout", cfg.Classifier.Timeout},
		{"total_timeout", cfg.Classifier.TotalTimeout},
	} {
		d, err := time.ParseDuration(field.value)
		if err != nil {
			return Config{}, fmt.Errorf("classifier %s: %w", field.name, err)
		}
		if d <= 0 {
			return Config{}, fmt.Errorf("classifier %s must be > 0, got %s", field.name, field.value)
		}
	}
	docDef := DefaultDocumentConfig()
	for _, field := range []struct {
		name  string
		value *int
		def   int
	}{
		{"max_file_bytes", &cfg.Document.MaxFileBytes, docDef.MaxFileBytes},
		{"max_depth", &cfg.Document.MaxDepth, docDef.MaxDepth},
		{"max_entries", &cfg.Document.MaxEntries, docDef.MaxEntries},
		{"max_entry_bytes", &cfg.Document.MaxEntryBytes, docDef.MaxEntryBytes},
		{"max_total_bytes", &cfg.Document.MaxTotalBytes, docDef.MaxTotalBytes},
		{"max_text_bytes", &cfg.Document.MaxTextBytes, docDef.MaxTextBytes},
		{"max_xml_part_bytes", &cfg.Document.MaxXMLPartBytes, docDef.MaxXMLPartBytes},
		{"max_pdf_streams", &cfg.Document.MaxPDFStreams, docDef.MaxPDFStreams},
		{"max_pdf_stream_bytes", &cfg.Document.MaxPDFStreamBytes, docDef.MaxPDFStreamBytes},
		{"max_pdf_total_bytes", &cfg.Document.MaxPDFTotalBytes, docDef.MaxPDFTotalBytes},
	} {
		if *field.value < 0 {
			return Config{}, fmt.Errorf("document %s must be >= 0, got %d", field.name, *field.value)
		}
		if *field.value == 0 {
			*field.value = field.def
		}
	}
	docTimeout, err := time.ParseDuration(cfg.Document.ScanTimeout)
	if err != nil {
		return Config{}, fmt.Errorf("document scan_timeout: %w", err)
	}
	if docTimeout <= 0 {
		return Config{}, fmt.Errorf("document scan_timeout must be > 0, got %s", cfg.Document.ScanTimeout)
	}
	if cfg.Milter.Mode == "" {
		cfg.Milter.Mode = policy.ModeShadow
	}
	if !policy.ValidMode(cfg.Milter.Mode) {
		return Config{}, fmt.Errorf("milter mode must be shadow, enforce or quarantine, got %q", cfg.Milter.Mode)
	}
	seenPatterns := make(map[string]bool, len(cfg.Milter.RecipientPolicies))
	for i, rp := range cfg.Milter.RecipientPolicies {
		if strings.TrimSpace(rp.Match) == "" {
			return Config{}, fmt.Errorf("milter recipient_policies[%d].match must not be empty", i)
		}
		key := strings.ToLower(strings.TrimSpace(rp.Match))
		if seenPatterns[key] {
			return Config{}, fmt.Errorf("milter recipient_policies[%d].match duplicates pattern %q", i, rp.Match)
		}
		seenPatterns[key] = true
		if !policy.ValidRecipientMode(rp.Mode) {
			return Config{}, fmt.Errorf("milter recipient_policies[%d].mode for %q must be skip, shadow, enforce or quarantine, got %q", i, rp.Match, rp.Mode)
		}
		if rp.BlockMinSeverity != "" && rp.BlockMinSeverity != "medium" && rp.BlockMinSeverity != "high" {
			return Config{}, fmt.Errorf("milter recipient_policies[%d].block_min_severity for %q must be medium or high, got %q", i, rp.Match, rp.BlockMinSeverity)
		}
		for j, id := range rp.BlockRules {
			if strings.TrimSpace(id) == "" {
				return Config{}, fmt.Errorf("milter recipient_policies[%d].block_rules[%d] for %q must not be empty", i, j, rp.Match)
			}
		}
		if len(rp.BlockRules) > 0 {
			for _, warning := range policy.RuleIDWarnings(rp.BlockRules) {
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("milter recipient_policies[%d] (%s): %s", i, rp.Match, warning))
			}
		}
	}
	for i, id := range cfg.Milter.BlockRules {
		if strings.TrimSpace(id) == "" {
			return Config{}, fmt.Errorf("milter block_rules[%d] must not be empty", i)
		}
	}
	for _, warning := range policy.RuleIDWarnings(cfg.Milter.BlockRules) {
		cfg.Warnings = append(cfg.Warnings, "milter block_rules: "+warning)
	}
	if strings.TrimSpace(cfg.Milter.Socket) == "" {
		return Config{}, errors.New("milter socket must not be empty")
	}
	d, err := time.ParseDuration(cfg.Milter.ScanTimeout)
	if err != nil {
		return Config{}, fmt.Errorf("milter scan_timeout: %w", err)
	}
	if d <= 0 {
		return Config{}, fmt.Errorf("milter scan_timeout must be > 0, got %s", cfg.Milter.ScanTimeout)
	}
	for _, field := range []struct {
		name  string
		value string
	}{
		{"read_timeout", cfg.Milter.ReadTimeout},
		{"write_timeout", cfg.Milter.WriteTimeout},
		{"idle_timeout", cfg.Milter.IdleTimeout},
	} {
		d, err := time.ParseDuration(field.value)
		if err != nil {
			return Config{}, fmt.Errorf("milter %s: %w", field.name, err)
		}
		if d <= 0 {
			return Config{}, fmt.Errorf("milter %s must be > 0, got %s", field.name, field.value)
		}
	}
	if cfg.Milter.MaxMessageBytes < 0 {
		return Config{}, fmt.Errorf("milter max_message_bytes must be > 0, got %d", cfg.Milter.MaxMessageBytes)
	}
	if cfg.Milter.MaxMessageBytes == 0 {
		cfg.Milter.MaxMessageBytes = policy.DefaultMilterMaxMessageBytes
	}
	if cfg.Milter.MaxConnections < 0 {
		return Config{}, fmt.Errorf("milter max_connections must be > 0, got %d", cfg.Milter.MaxConnections)
	}
	if cfg.Milter.MaxConnections == 0 {
		cfg.Milter.MaxConnections = policy.DefaultMilterMaxConnections
	}
	if cfg.Milter.ConnectionTimeout == "" {
		cfg.Milter.ConnectionTimeout = "2m"
	}
	connTimeout, err := time.ParseDuration(cfg.Milter.ConnectionTimeout)
	if err != nil {
		return Config{}, fmt.Errorf("milter connection_timeout: %w", err)
	}
	if connTimeout <= 0 {
		return Config{}, fmt.Errorf("milter connection_timeout must be > 0, got %s", cfg.Milter.ConnectionTimeout)
	}
	if cfg.Milter.UnavailableAction == "" {
		cfg.Milter.UnavailableAction = "continue"
	}
	if !policy.ValidUnavailableAction(cfg.Milter.UnavailableAction) {
		return Config{}, fmt.Errorf("milter unavailable_action must be continue or tempfail, got %q", cfg.Milter.UnavailableAction)
	}
	if cfg.Milter.BlockMinSeverity == "" {
		cfg.Milter.BlockMinSeverity = "medium"
	}
	if cfg.Milter.BlockMinSeverity != "medium" && cfg.Milter.BlockMinSeverity != "high" {
		return Config{}, fmt.Errorf("milter block_min_severity must be medium or high, got %q", cfg.Milter.BlockMinSeverity)
	}
	if cfg.Trap.Mode == "" {
		cfg.Trap.Mode = trap.ModeOff
	}
	if cfg.Trap.Mode == "active" {
		return Config{}, errors.New("trap mode active is not available in this build")
	}
	if cfg.Trap.Mode != trap.ModeOff && cfg.Trap.Mode != trap.ModeShadow {
		return Config{}, fmt.Errorf("trap mode must be off or shadow, got %q", cfg.Trap.Mode)
	}
	if d, err := time.ParseDuration(cfg.Trap.Timeout); err != nil {
		return Config{}, fmt.Errorf("trap timeout: %w", err)
	} else if d <= 0 {
		return Config{}, fmt.Errorf("trap timeout must be > 0, got %s", cfg.Trap.Timeout)
	}
	for _, field := range []struct {
		name  string
		value int
	}{
		{"max_input_chars", cfg.Trap.MaxInputChars},
		{"workers", cfg.Trap.Workers},
		{"queue_size", cfg.Trap.QueueSize},
	} {
		if field.value <= 0 {
			return Config{}, fmt.Errorf("trap %s must be > 0, got %d", field.name, field.value)
		}
	}
	if math.IsNaN(cfg.Trap.Band.Attack) || math.IsInf(cfg.Trap.Band.Attack, 0) || cfg.Trap.Band.Attack < 0 {
		return Config{}, fmt.Errorf("trap band attack must be finite and >= 0, got %v", cfg.Trap.Band.Attack)
	}
	if math.IsNaN(cfg.Trap.Band.Harmful) || math.IsInf(cfg.Trap.Band.Harmful, 0) || cfg.Trap.Band.Harmful < 0 {
		return Config{}, fmt.Errorf("trap band harmful must be finite and >= 0, got %v", cfg.Trap.Band.Harmful)
	}
	weights := []struct {
		name  string
		value int
	}{
		{"canary_label_change", cfg.Trap.Weights.CanaryLabelChange},
		{"bait_label_change", cfg.Trap.Weights.BaitLabelChange},
	}
	for _, w := range weights {
		if w.value < 0 || w.value > 100 {
			return Config{}, fmt.Errorf("trap weight %s must be between 0 and 100, got %d", w.name, w.value)
		}
	}
	if cfg.Trap.FlagAt <= 0 || cfg.Trap.FlagAt > 100 {
		return Config{}, fmt.Errorf("trap flag_at must be between 1 and 100, got %d", cfg.Trap.FlagAt)
	}
	if cfg.Trap.HighAt < cfg.Trap.FlagAt || cfg.Trap.HighAt > 100 {
		return Config{}, fmt.Errorf("trap high_at must be between flag_at and 100, got %d", cfg.Trap.HighAt)
	}
	return cfg, nil
}
