package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestVersionCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runContext(t.Context(), []string{"version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "mimefence dev") || !strings.Contains(stdout.String(), "commit unknown") || stderr.Len() != 0 {
		t.Fatalf("stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runContext(t.Context(), []string{"version", "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr.String())
	}
	var info versionInfo
	if err := json.Unmarshal(stdout.Bytes(), &info); err != nil {
		t.Fatalf("decode version: %v (stdout %q)", err, stdout.String())
	}
	if info.Version != "dev" || info.Commit != "unknown" || info.BuildDate != "unknown" || info.GoVersion == "" {
		t.Fatalf("version info = %+v", info)
	}
}

func TestVersionCommandUsage(t *testing.T) {
	for _, args := range [][]string{{"version", "extra"}, {"version", "--bogus"}} {
		var stdout, stderr bytes.Buffer
		if code := runContext(t.Context(), args, &stdout, &stderr); code != 2 {
			t.Fatalf("args %v: exit = %d, want 2", args, code)
		}
		if stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("args %v: stdout = %q, stderr = %q", args, stdout.String(), stderr.String())
		}
	}
}
