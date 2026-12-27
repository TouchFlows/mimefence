// Package config loads MIMEFence JSON configuration.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/policy"
)

// Config is the top-level JSON configuration.
type Config struct {
	Classifier ClassifierConfig `json:"classifier"`
	Milter     MilterConfig     `json:"milter"`
}

// MilterConfig configures the Postfix Milter adapter. Mode is shadow only in
// Phase 3. ScanTimeout is a duration string that bounds one whole scan.
type MilterConfig struct {
	Socket          string `json:"socket"`
	Mode            string `json:"mode"`
	ScanTimeout     string `json:"scan_timeout"`
	MaxMessageBytes int    `json:"max_message_bytes"`
	MaxConnections  int    `json:"max_connections"`
}

const (
	defaultMilterMaxMessageBytes = 64 << 20
	defaultMilterMaxConnections  = 64
)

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
		Milter: MilterConfig{
			Socket:          "/var/spool/postfix/mimefence/mimefence.sock",
			Mode:            policy.ModeShadow,
			ScanTimeout:     "30s",
			MaxMessageBytes: defaultMilterMaxMessageBytes,
			MaxConnections:  defaultMilterMaxConnections,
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
	if cfg.Milter.Mode == "" {
		cfg.Milter.Mode = policy.ModeShadow
	}
	if !policy.ValidMode(cfg.Milter.Mode) {
		return Config{}, fmt.Errorf("milter mode must be %s, got %q", policy.ModeShadow, cfg.Milter.Mode)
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
	if cfg.Milter.MaxMessageBytes < 0 {
		return Config{}, fmt.Errorf("milter max_message_bytes must be > 0, got %d", cfg.Milter.MaxMessageBytes)
	}
	if cfg.Milter.MaxMessageBytes == 0 {
		cfg.Milter.MaxMessageBytes = defaultMilterMaxMessageBytes
	}
	if cfg.Milter.MaxConnections < 0 {
		return Config{}, fmt.Errorf("milter max_connections must be > 0, got %d", cfg.Milter.MaxConnections)
	}
	if cfg.Milter.MaxConnections == 0 {
		cfg.Milter.MaxConnections = defaultMilterMaxConnections
	}
	return cfg, nil
}
