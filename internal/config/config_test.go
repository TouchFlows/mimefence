package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TouchFlows/mimefence/internal/classifier"
)

func TestDefaultThresholds(t *testing.T) {
	cfg := Default()
	if cfg.Classifier.Backend != "off" {
		t.Fatalf("backend = %q, want off", cfg.Classifier.Backend)
	}
	if cfg.Classifier.Threads != 0 || cfg.Classifier.Timeout != "2s" || cfg.Classifier.TotalTimeout != "30s" {
		t.Fatalf("limits = threads %d timeout %q total_timeout %q", cfg.Classifier.Threads, cfg.Classifier.Timeout, cfg.Classifier.TotalTimeout)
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

func TestParseClassifierLimits(t *testing.T) {
	cfg, err := Parse([]byte(`{
		"classifier": {
			"threads": 2,
			"timeout": "500ms",
			"total_timeout": "10s"
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Classifier.Threads != 2 || cfg.Classifier.Timeout != "500ms" || cfg.Classifier.TotalTimeout != "10s" {
		t.Fatalf("limits = %+v", cfg.Classifier)
	}

	cfg, err = Parse([]byte(`{"classifier":{"backend":"onnx"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Classifier.Threads != 0 || cfg.Classifier.Timeout != "2s" || cfg.Classifier.TotalTimeout != "30s" {
		t.Fatalf("default limits = %+v", cfg.Classifier)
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
		`{"classifier":{"timeout":"soon"}}`,
		`{"classifier":{"timeout":"0s"}}`,
		`{"classifier":{"timeout":""}}`,
		`{"classifier":{"timeout":"-1s"}}`,
		`{"classifier":{"total_timeout":"nope"}}`,
		`{"classifier":{"total_timeout":"0s"}}`,
		`{"classifier":{"threads":-1}}`,
		`{} {}`,
	}
	for _, raw := range cases {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("Parse(%s) accepted invalid config", raw)
		}
	}
}

func TestMilterConfigDefaultsAndParse(t *testing.T) {
	cfg := Default()
	if cfg.Milter.Socket != "/var/spool/postfix/mimefence/mimefence.sock" || cfg.Milter.Mode != "shadow" || cfg.Milter.ScanTimeout != "30s" || cfg.Milter.ReadTimeout != "5s" || cfg.Milter.WriteTimeout != "5s" || cfg.Milter.IdleTimeout != "5m" || cfg.Milter.MaxMessageBytes != 64<<20 || cfg.Milter.MaxConnections != 64 || cfg.Milter.ConnectionTimeout != "2m" || cfg.Milter.UnavailableAction != "continue" || cfg.Milter.AuditLog != "" {
		t.Fatalf("milter defaults = %+v", cfg.Milter)
	}
	cfg, err := Parse([]byte(`{"milter":{"socket":"/tmp/m.sock","mode":"shadow","scan_timeout":"5s","read_timeout":"2s","write_timeout":"3s","idle_timeout":"90s","max_message_bytes":1024,"max_connections":5,"connection_timeout":"45s","unavailable_action":"tempfail","audit_log":"/var/log/mimefence/audit.jsonl","metrics_addr":"127.0.0.1:9090"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Milter.Socket != "/tmp/m.sock" || cfg.Milter.Mode != "shadow" || cfg.Milter.ScanTimeout != "5s" || cfg.Milter.ReadTimeout != "2s" || cfg.Milter.WriteTimeout != "3s" || cfg.Milter.IdleTimeout != "90s" || cfg.Milter.MaxMessageBytes != 1024 || cfg.Milter.MaxConnections != 5 || cfg.Milter.ConnectionTimeout != "45s" || cfg.Milter.UnavailableAction != "tempfail" || cfg.Milter.AuditLog != "/var/log/mimefence/audit.jsonl" || cfg.Milter.MetricsAddr != "127.0.0.1:9090" {
		t.Fatalf("milter config = %+v", cfg.Milter)
	}
}

func TestParseRejectsInvalidMilterConfig(t *testing.T) {
	for _, raw := range []string{
		`{"milter":{"socket":""}}`,
		`{"milter":{"socket":"   "}}`,
		`{"milter":{"scan_timeout":"soon"}}`,
		`{"milter":{"scan_timeout":"0s"}}`,
		`{"milter":{"scan_timeout":"-1s"}}`,
		`{"milter":{"read_timeout":"soon"}}`,
		`{"milter":{"read_timeout":"0s"}}`,
		`{"milter":{"read_timeout":"-1s"}}`,
		`{"milter":{"write_timeout":"soon"}}`,
		`{"milter":{"write_timeout":"0s"}}`,
		`{"milter":{"write_timeout":"-1s"}}`,
		`{"milter":{"idle_timeout":"soon"}}`,
		`{"milter":{"idle_timeout":"0s"}}`,
		`{"milter":{"idle_timeout":"-1s"}}`,
		`{"milter":{"max_message_bytes":-1}}`,
		`{"milter":{"max_connections":-1}}`,
		`{"milter":{"connection_timeout":"soon"}}`,
		`{"milter":{"connection_timeout":"0s"}}`,
		`{"milter":{"connection_timeout":"-1s"}}`,
		`{"milter":{"unavailable_action":"defer"}}`,
		`{"milter":{"unknown":1}}`,
		`{"milter":{"recipient_policies":[{"match":"","mode":"shadow"}]}}`,
		`{"milter":{"recipient_policies":[{"match":"*@example.com","mode":"bogus"}]}}`,
		`{"milter":{"block_min_severity":"low"}}`,
		`{"milter":{"block_rules":[""]}}`,
		`{"milter":{"recipient_policies":[{"match":"*@example.com","mode":"shadow"},{"match":"*@EXAMPLE.com","mode":"enforce"}]}}`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("Parse(%s) accepted invalid milter config", raw)
		}
	}
}

func TestParseBlockThreshold(t *testing.T) {
	cfg, err := Parse([]byte(`{"milter":{"block_min_severity":"high","block_rules":["PI-002","CLF-001"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Milter.BlockMinSeverity != "high" || len(cfg.Milter.BlockRules) != 2 {
		t.Fatalf("block config = %+v", cfg.Milter)
	}
	cfg, err = Parse([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Milter.BlockMinSeverity != "medium" {
		t.Fatalf("default block_min_severity = %q, want medium", cfg.Milter.BlockMinSeverity)
	}
}

func TestParseWarnsOnBlockRuleIDs(t *testing.T) {
	cfg, err := Parse([]byte(`{"milter":{"block_rules":["PI-002","BAD-001","PI-002"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `milter block_rules: unknown rule ID "BAD-001"|milter block_rules: duplicate rule ID "PI-002"`
	if got := strings.Join(cfg.Warnings, "|"); got != want {
		t.Fatalf("warnings = %q, want %q", got, want)
	}
	cfg, err = Parse([]byte(`{"milter":{"block_rules":["PI-001","CLF-001"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Warnings) != 0 {
		t.Fatalf("valid block rules produced warnings: %v", cfg.Warnings)
	}
}

func TestParseRecipientPolicies(t *testing.T) {
	cfg, err := Parse([]byte(`{"milter":{"recipient_policies":[{"match":"*@example.com","mode":"enforce"},{"match":"admin@example.com","mode":"skip"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Milter.RecipientPolicies) != 2 {
		t.Fatalf("recipient_policies = %+v", cfg.Milter.RecipientPolicies)
	}
	if cfg.Milter.RecipientPolicies[0].Match != "*@example.com" || cfg.Milter.RecipientPolicies[0].Mode != "enforce" {
		t.Fatalf("first policy = %+v", cfg.Milter.RecipientPolicies[0])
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

func FuzzParseConfig(f *testing.F) {
	f.Add([]byte(`{"milter":{"mode":"shadow"}}`))
	f.Add([]byte(`{"classifier":{"backend":"onnx","model":"m.onnx","tokenizer":"t.json"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Parse(data)
	})
}
