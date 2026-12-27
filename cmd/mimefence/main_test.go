package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestRunFixtures(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		wantStatus verdict.Status
	}{
		{"clean", filepath.Join("..", "..", "testdata", "benign", "plain.eml"), verdict.StatusClean},
		{"attack", filepath.Join("..", "..", "testdata", "attacks", "hidden-instruction.eml"), verdict.StatusSuspicious},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run([]string{"scan", tc.path}, &stdout, &stderr); code != 0 {
				t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
			}
			var v verdict.Verdict
			if err := json.Unmarshal(stdout.Bytes(), &v); err != nil {
				t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
			}
			if v.SchemaVersion != verdict.SchemaVersion || v.Status != tc.wantStatus {
				t.Fatalf("verdict = %+v, want schema %s status %s", v, verdict.SchemaVersion, tc.wantStatus)
			}
			if tc.wantStatus == verdict.StatusClean && len(v.Findings) != 0 {
				t.Fatalf("findings = %+v, want none", v.Findings)
			}
			if tc.wantStatus == verdict.StatusSuspicious && len(v.Findings) == 0 {
				t.Fatal("expected at least one finding")
			}
		})
	}
}

func TestRunInvalidLimits(t *testing.T) {
	benign := filepath.Join("..", "..", "testdata", "benign", "plain.eml")
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"zero timeout", []string{"scan", "--timeout", "0s", benign}, "--timeout"},
		{"negative timeout", []string{"scan", "--timeout", "-1s", benign}, "--timeout"},
		{"bad timeout", []string{"scan", "--timeout", "soon", benign}, "timeout"},
		{"zero total timeout", []string{"scan", "--total-timeout", "0s", benign}, "--total-timeout"},
		{"negative total timeout", []string{"scan", "--total-timeout", "-1s", benign}, "--total-timeout"},
		{"negative threads", []string{"scan", "--threads", "-1", benign}, "--threads"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr %q)", code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
			if !strings.Contains(stderr.String(), tc.wantErr) {
				t.Fatalf("stderr = %q, want %q", stderr.String(), tc.wantErr)
			}
		})
	}
}

func TestRunAcceptsLimits(t *testing.T) {
	benign := filepath.Join("..", "..", "testdata", "benign", "plain.eml")
	for _, args := range [][]string{
		{"scan", "--timeout", "3s", "--total-timeout", "10s", "--threads", "2", benign},
		{"scan", "--threads", "0", benign},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 0 {
			t.Fatalf("args %v: exit = %d, stderr = %q", args, code, stderr.String())
		}
	}
}

func TestRunMalformedMIME(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.eml")
	data := "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=abc\r\n\r\n--abc\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", path}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit = %d, want 2 (stderr %q)", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "bad.eml") {
		t.Fatalf("stderr = %q, want file name", stderr.String())
	}
}

func buildCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "mimefence")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// TestCLIEntryPoint exercises the real binary through main(). It checks both
// admitted invocations (scan of .eml files) and rejected ones (usage errors).
func runCLI(t *testing.T, bin string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run binary: %v", err)
		}
		code = exitErr.ExitCode()
	}
	return code, stdout.String(), stderr.String()
}

func TestCLIUnavailableClassifierFallback(t *testing.T) {
	bin := buildCLI(t)
	benign := filepath.Join("..", "..", "testdata", "benign", "plain.eml")
	attack := filepath.Join("..", "..", "testdata", "attacks", "hidden-instruction.eml")

	code, stdout, stderr := runCLI(t, bin, "scan", "--classifier=onnx", "--model", "model.onnx", "--tokenizer", "tokenizer.json", benign)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	var v verdict.Verdict
	if err := json.Unmarshal([]byte(stdout), &v); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout)
	}
	if v.Status != verdict.StatusUnavailable || v.Classifier == nil || v.Classifier.Status != "unavailable" || v.Classifier.Backend != "onnx" {
		t.Fatalf("benign fallback verdict = %+v", v)
	}
	if len(v.Findings) != 0 {
		t.Fatalf("findings = %+v, want none", v.Findings)
	}

	code, stdout, stderr = runCLI(t, bin, "scan", "--classifier", "onnx", attack)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	v = verdict.Verdict{}
	if err := json.Unmarshal([]byte(stdout), &v); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout)
	}
	if v.Status != verdict.StatusSuspicious || v.Classifier == nil || v.Classifier.Status != "unavailable" {
		t.Fatalf("attack fallback verdict = %+v", v)
	}
	if len(v.Findings) == 0 {
		t.Fatal("deterministic findings lost")
	}

	code, _, stderr = runCLI(t, bin, "scan", "--classifier", "bogus", benign)
	if code != 2 || !strings.Contains(stderr, "unknown classifier backend") {
		t.Fatalf("unknown backend: exit = %d, stderr = %q", code, stderr)
	}
}

func TestCLIConfigLoading(t *testing.T) {
	bin := buildCLI(t)
	benign := filepath.Join("..", "..", "testdata", "benign", "plain.eml")
	dir := t.TempDir()

	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(t, bin, "scan", "--config", bad, benign)
	if code != 2 || !strings.Contains(stderr, "config") {
		t.Fatalf("bad config: exit = %d, stderr = %q", code, stderr)
	}

	missing := filepath.Join(dir, "missing.json")
	code, _, stderr = runCLI(t, bin, "scan", "--config", missing, benign)
	if code != 2 || !strings.Contains(stderr, "config") {
		t.Fatalf("missing config: exit = %d, stderr = %q", code, stderr)
	}

	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"classifier":{"backend":"bogus"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCLI(t, bin, "scan", "--config", cfgPath, benign)
	if code != 2 || !strings.Contains(stderr, "unknown classifier backend") {
		t.Fatalf("config backend: exit = %d, stderr = %q", code, stderr)
	}
}

func TestCLIEntryPoint(t *testing.T) {
	bin := buildCLI(t)
	benign := filepath.Join("..", "..", "testdata", "benign", "plain.eml")
	attack := filepath.Join("..", "..", "testdata", "attacks", "hidden-instruction.eml")
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "admitted clean scan", args: []string{"scan", benign}, wantCode: 0, wantStdout: `"status": "clean"`},
		{name: "admitted attack scan", args: []string{"scan", attack}, wantCode: 0, wantStdout: `"status": "suspicious"`},
		{name: "rejected no command", args: nil, wantCode: 2, wantStderr: usage},
		{name: "rejected unknown command", args: []string{"version"}, wantCode: 2, wantStderr: usage},
		{name: "rejected extra argument", args: []string{"scan", benign, attack}, wantCode: 2, wantStderr: usage},
		{name: "rejected missing file", args: []string{"scan", filepath.Join(t.TempDir(), "missing.eml")}, wantCode: 2, wantStderr: "mimefence:"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(bin, tc.args...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			code := 0
			if err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatalf("run binary: %v", err)
				}
				code = exitErr.ExitCode()
			}
			if code != tc.wantCode {
				t.Fatalf("exit = %d, want %d\nstdout: %s\nstderr: %s", code, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantStdout != "" && !strings.Contains(stdout.String(), tc.wantStdout) {
				t.Fatalf("stdout = %q, want %q", stdout.String(), tc.wantStdout)
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("stderr = %q, want %q", stderr.String(), tc.wantStderr)
			}
			if tc.wantCode != 0 && stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty on error", stdout.String())
			}
		})
	}
}
