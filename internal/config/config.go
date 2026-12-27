// Package config loads MIMEFence JSON configuration.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/TouchFlows/mimefence/internal/classifier"
)

// Config is the top-level JSON configuration.
type Config struct {
	Classifier ClassifierConfig `json:"classifier"`
}

// ClassifierConfig configures the optional classifier backend and thresholds.
type ClassifierConfig struct {
	Backend    string             `json:"backend"`
	Model      string             `json:"model"`
	Tokenizer  string             `json:"tokenizer"`
	Thresholds map[string]float64 `json:"thresholds"`
}

// Default returns the built-in configuration with Fortress-XS calibrated
// thresholds and the classifier disabled.
func Default() Config {
	return Config{
		Classifier: ClassifierConfig{
			Backend:    "off",
			Thresholds: classifier.DefaultThresholds(),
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
	return cfg, nil
}
