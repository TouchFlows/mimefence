package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/TouchFlows/mimefence/internal/classifier"
)

func TestDefaultThresholds(t *testing.T) {
	cfg := Default()
	if cfg.Classifier.Backend != "off" {
		t.Fatalf("backend = %q, want off", cfg.Classifier.Backend)
	}
	if classifier.DefaultAttackThreshold != 2.7634 || classifier.DefaultHarmfulThreshold != 1.1479 {
		t.Fatalf("Fortress defaults changed: attack %v harmful %v", classifier.DefaultAttackThreshold, classifier.DefaultHarmfulThreshold)
	}
	thresholds := cfg.Classifier.Thresholds
	if got := thresholds[classifier.OutputAttack]; got != classifier.DefaultAttackThreshold {
		t.Fatalf("attack threshold = %v, want %v", got, classifier.DefaultAttackThreshold)
	}
	if got := thresholds[classifier.OutputHarmful]; got != classifier.DefaultHarmfulThreshold {
		t.Fatalf("harmful threshold = %v, want %v", got, classifier.DefaultHarmfulThreshold)
	}
}

func TestParseOverridesThresholdsAndFillsDefaults(t *testing.T) {
	cfg, err := Parse([]byte(`{
		"classifier": {
			"backend": "onnx",
			"model": "model.onnx",
			"tokenizer": "tokenizer.json",
			"thresholds": {"attack": -4.1197}
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Classifier.Backend != "onnx" || cfg.Classifier.Model != "model.onnx" || cfg.Classifier.Tokenizer != "tokenizer.json" {
		t.Fatalf("classifier config = %+v", cfg.Classifier)
	}
	if cfg.Classifier.Thresholds[classifier.OutputAttack] != -4.1197 {
		t.Fatalf("attack threshold = %v, want override", cfg.Classifier.Thresholds[classifier.OutputAttack])
	}
	if cfg.Classifier.Thresholds[classifier.OutputHarmful] != classifier.DefaultHarmfulThreshold {
		t.Fatalf("harmful threshold = %v, want default %v", cfg.Classifier.Thresholds[classifier.OutputHarmful], classifier.DefaultHarmfulThreshold)
	}
}

func TestParseKeepsDefaultsForEmptyThresholds(t *testing.T) {
	for _, raw := range []string{
		`{"classifier":{"thresholds":{}}}`,
		`{"classifier":{"thresholds":null}}`,
	} {
		cfg, err := Parse([]byte(raw))
		if err != nil {
			t.Fatalf("Parse(%s): %v", raw, err)
		}
		if cfg.Classifier.Thresholds[classifier.OutputAttack] != classifier.DefaultAttackThreshold ||
			cfg.Classifier.Thresholds[classifier.OutputHarmful] != classifier.DefaultHarmfulThreshold {
			t.Fatalf("Parse(%s) thresholds = %v", raw, cfg.Classifier.Thresholds)
		}
	}
}

func TestParseRejectsInvalidConfig(t *testing.T) {
	cases := []string{
		`{`,
		`{"classifier":{"threshholds":{}}}`,
		`{"classifier":{"thresholds":{"atack":1}}}`,
		`{"classifier":{"thresholds":{" ":1}}}`,
		`{"classifier":{"thresholds":{"attack":1e999}}}`,
		`{} {}`,
	}
	for _, raw := range cases {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("Parse(%s) accepted invalid config", raw)
		}
	}
}

func TestLoadReadsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"classifier":{"thresholds":{"harmful":0.5}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Classifier.Thresholds[classifier.OutputHarmful] != 0.5 {
		t.Fatalf("harmful threshold = %v, want 0.5", cfg.Classifier.Thresholds[classifier.OutputHarmful])
	}
	if cfg.Classifier.Thresholds[classifier.OutputAttack] != classifier.DefaultAttackThreshold {
		t.Fatalf("attack threshold = %v, want default", cfg.Classifier.Thresholds[classifier.OutputAttack])
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing config accepted")
	}
}
