package main

import (
	"bytes"
	"encoding/json"
	"runtime/debug"
	"strings"
	"testing"
)

func TestVersionCommand(t *testing.T) {
	oldRead := readBuildInfo
	oldDeploy := deployVersionJSON
	readBuildInfo = func() (*debug.BuildInfo, bool) { return nil, false }
	deployVersionJSON = nil
	defer func() {
		readBuildInfo = oldRead
		deployVersionJSON = oldDeploy
	}()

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

func TestVersionResolvesDeployCommit(t *testing.T) {
	raw := []byte(`{"commit":"e3bfa9574f12793c73b924cda6ad61978a6492c8"}`)
	info := resolveVersionInfo(nil, raw)
	if info.Commit != "e3bfa9574f12" {
		t.Fatalf("commit = %q, want e3bfa9574f12", info.Commit)
	}
}

func TestVersionResolvesVCSCommit(t *testing.T) {
	bi := &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: "a76aa832c707a037bab3f4c71644e9738acd6ba7"},
	}}
	info := resolveVersionInfo(bi, []byte("not json"))
	if info.Commit != "a76aa832c707" {
		t.Fatalf("commit = %q, want a76aa832c707", info.Commit)
	}
}

func TestVersionExplicitBuildMetadataWins(t *testing.T) {
	oldCommit, oldDate := buildCommit, buildDate
	buildCommit, buildDate = "abc123def456", "2026-01-02T03:04:05Z"
	defer func() {
		buildCommit, buildDate = oldCommit, oldDate
	}()

	bi := &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: "a76aa832c707a037bab3f4c71644e9738acd6ba7"},
	}}
	info := resolveVersionInfo(bi, []byte(`{"commit":"e3bfa9574f12793c73b924cda6ad61978a6492c8"}`))
	if info.Commit != "abc123def456" || info.BuildDate != "2026-01-02T03:04:05Z" {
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
