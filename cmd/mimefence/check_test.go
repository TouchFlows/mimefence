package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckValidConfig(t *testing.T) {
	dir := t.TempDir()
	auditDir := filepath.Join(dir, "logs")
	if err := os.Mkdir(auditDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	body := fmt.Sprintf(`{
		"classifier": {"backend": "off"},
		"milter": {
			"socket": %q,
			"audit_log": %q,
			"block_rules": ["PI-001", "CLF-001"]
		}
	}`, filepath.Join(dir, "mimefence.sock"), filepath.Join(auditDir, "audit.jsonl"))
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runContext(context.Background(), []string{"check", "--config", cfgPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "OK:") || stderr.Len() != 0 {
		t.Fatalf("stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}
}

func TestCheckReportsProblems(t *testing.T) {
	dir := t.TempDir()
	auditDir := filepath.Join(dir, "logs")
	if err := os.Mkdir(auditDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCfg := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	tests := []struct {
		name    string
		cfg     string
		wantErr []string
	}{
		{
			name: "unknown and duplicate rule IDs",
			cfg:  fmt.Sprintf(`{"classifier":{"backend":"off"},"milter":{"socket":%q,"block_rules":["PI-001","BAD-001","PI-001"]}}`, filepath.Join(dir, "mimefence.sock")),
			wantErr: []string{
				`milter block_rules: unknown rule ID "BAD-001"`,
				`milter block_rules: duplicate rule ID "PI-001"`,
			},
		},
		{
			name:    "missing socket directory",
			cfg:     fmt.Sprintf(`{"classifier":{"backend":"off"},"milter":{"socket":%q}}`, filepath.Join(dir, "missing", "mimefence.sock")),
			wantErr: []string{"socket directory"},
		},
		{
			name:    "socket path is not a socket",
			cfg:     fmt.Sprintf(`{"classifier":{"backend":"off"},"milter":{"socket":%q}}`, writeCfg("not-a-socket", "x")),
			wantErr: []string{"exists and is not a socket"},
		},
		{
			name:    "missing audit log directory",
			cfg:     fmt.Sprintf(`{"classifier":{"backend":"off"},"milter":{"socket":%q,"audit_log":%q}}`, filepath.Join(dir, "mimefence.sock"), filepath.Join(dir, "missing", "audit.jsonl")),
			wantErr: []string{"audit log directory"},
		},
		{
			name:    "audit log path is a directory",
			cfg:     fmt.Sprintf(`{"classifier":{"backend":"off"},"milter":{"socket":%q,"audit_log":%q}}`, filepath.Join(dir, "mimefence.sock"), auditDir),
			wantErr: []string{"is a directory"},
		},
		{
			name:    "missing classifier model and tokenizer",
			cfg:     fmt.Sprintf(`{"classifier":{"backend":"onnx","model":%q,"tokenizer":%q},"milter":{"socket":%q}}`, filepath.Join(dir, "missing.onnx"), filepath.Join(dir, "missing.json"), filepath.Join(dir, "mimefence.sock")),
			wantErr: []string{"classifier model", "classifier tokenizer"},
		},
		{
			name:    "unknown classifier backend",
			cfg:     fmt.Sprintf(`{"classifier":{"backend":"bogus"},"milter":{"socket":%q}}`, filepath.Join(dir, "mimefence.sock")),
			wantErr: []string{"unknown classifier backend"},
		},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := writeCfg(fmt.Sprintf("bad-%d.json", i), tc.cfg)
			var stdout, stderr bytes.Buffer
			code := runContext(context.Background(), []string{"check", "--config", cfgPath}, &stdout, &stderr)
			if code != 1 {
				t.Fatalf("exit = %d, want 1 (stderr %q)", code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
			for _, want := range tc.wantErr {
				if !strings.Contains(stderr.String(), want) {
					t.Fatalf("stderr = %q, want %q", stderr.String(), want)
				}
			}
		})
	}
}

func TestCheckBadConfigAndUsage(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"bad config", []string{"check", "--config", bad}, 1, "config"},
		{"missing config", []string{"check", "--config", filepath.Join(dir, "missing.json")}, 1, "config"},
		{"extra argument", []string{"check", "extra"}, 2, checkUsage},
		{"unknown flag", []string{"check", "--bogus"}, 2, "flag provided but not defined"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runContext(context.Background(), tc.args, &stdout, &stderr)
			if code != tc.code {
				t.Fatalf("exit = %d, want %d (stderr %q)", code, tc.code, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("stderr = %q, want %q", stderr.String(), tc.want)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
		})
	}
}
