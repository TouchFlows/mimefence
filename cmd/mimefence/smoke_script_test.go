package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TouchFlows/mimefence/internal/document"
	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/message"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func runSmokeOpenDKIMCheck(t *testing.T, logBody, qid string) (string, int) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "mail.log")
	if err := os.WriteFile(logPath, []byte(logBody), 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join("..", "..", "docs", "smoke-signed-mail.sh")
	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(),
		"SMOKE_SIGNED_MAIL_TEST=opendkim",
		"MAIL_LOG="+logPath,
		"DKIM_SELECTOR=dkim",
		"DKIM_DOMAIN=touchflows.com",
		"SMOKE_SIGNED_MAIL_TEST_QID="+qid,
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return string(out), exitErr.ExitCode()
	}
	t.Fatalf("run smoke script: %v", err)
	return "", 0
}

func TestSmokeScriptLocalhostSkipsOpenDKIMWarning(t *testing.T) {
	out, code := runSmokeOpenDKIMCheck(t, "2026-12-30T22:58:32+00:00 ns3086 postfix/smtpd[1676685]: 87EA8C0647DD: client=localhost[127.0.0.1]\n", "87EA8C0647DD")
	if code != 0 {
		t.Fatalf("exit = %d, output = %s", code, out)
	}
	if !strings.Contains(out, "OpenDKIM skips internal hosts") {
		t.Fatalf("output does not state OpenDKIM skips internal hosts: %s", out)
	}
	if !strings.Contains(out, "skipped internal host localhost[127.0.0.1]") {
		t.Fatalf("output does not name localhost: %s", out)
	}
	if strings.Contains(out, "WARNING:") || !strings.Contains(out, "WARNINGS=0") {
		t.Fatalf("localhost produced an OpenDKIM warning: %s", out)
	}
}

func TestSmokeScriptExternalMissingOpenDKIMStillWarns(t *testing.T) {
	out, code := runSmokeOpenDKIMCheck(t, "2026-12-30T22:58:32+00:00 ns3086 postfix/smtpd[1676685]: 87EA8C0647DD: client=mail.example[203.0.113.5]\n", "87EA8C0647DD")
	if code != 0 {
		t.Fatalf("exit = %d, output = %s", code, out)
	}
	if !strings.Contains(out, "WARNING: no OpenDKIM result") || !strings.Contains(out, "WARNINGS=1") {
		t.Fatalf("external missing result did not warn: %s", out)
	}
}

func TestSmokeScriptDeepAttachmentNeedsDeepDocuments(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "deep-attachment.eml")
	script := filepath.Join("..", "..", "docs", "smoke-signed-mail.sh")
	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(),
		"SMOKE_SIGNED_MAIL_TEST=deep-message",
		"SMOKE_SIGNED_MAIL_TEST_OUT="+outPath,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generate deep attachment message: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "X-Smoke-Test: 1") {
		t.Fatal("generated smoke message is missing X-Smoke-Test: 1")
	}
	msg, err := message.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	base := inspect.ScanExtraction(context.Background(), message.Extract(msg), inspect.Options{})
	if base.Status != verdict.StatusClean {
		t.Fatalf("base scan = %+v, want clean", base)
	}
	deep := document.ScanEmail(context.Background(), raw, inspect.Options{}, document.DefaultLimits())
	if deep.Status != verdict.StatusSuspicious {
		t.Fatalf("deep scan = %+v, want suspicious", deep)
	}
	found := false
	for _, f := range deep.Findings {
		if f.Category == verdict.CategoryHiddenDocument && f.Location.Feature == document.FeatureComment &&
			strings.HasSuffix(f.Location.Part, "word/comments.xml") {
			found = true
		}
	}
	if !found {
		t.Fatalf("findings = %+v, want hidden document comment", deep.Findings)
	}
}

func runSmokeMessageHook(t *testing.T, hook string) []byte {
	t.Helper()
	outPath := filepath.Join(t.TempDir(), "message.eml")
	script := filepath.Join("..", "..", "docs", "smoke-signed-mail.sh")
	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(),
		"SMOKE_SIGNED_MAIL_TEST="+hook,
		"SMOKE_SIGNED_MAIL_TEST_OUT="+outPath,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generate %s message: %v\n%s", hook, err, out)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSmokeScriptQuarantineThresholdMessages(t *testing.T) {
	cases := []struct {
		name     string
		hook     string
		ruleID   string
		severity verdict.Severity
	}{
		{"high_attack", "high-message", "PI-001", verdict.SeverityHigh},
		{"unizw", "unizw-message", "UNI-ZW", verdict.SeverityMedium},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := runSmokeMessageHook(t, tc.hook)
			if !strings.Contains(string(raw), "X-Smoke-Test: 1") {
				t.Fatal("generated smoke message is missing X-Smoke-Test: 1")
			}
			msg, err := message.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			scan := inspect.ScanExtraction(context.Background(), message.Extract(msg), inspect.Options{})
			if scan.Status != verdict.StatusSuspicious {
				t.Fatalf("scan status = %q, want suspicious", scan.Status)
			}
			for _, f := range scan.Findings {
				if f.RuleID == tc.ruleID && f.Severity == tc.severity {
					return
				}
			}
			t.Fatalf("findings = %+v, want %s with severity %s", scan.Findings, tc.ruleID, tc.severity)
		})
	}
}

func TestSmokeScriptCoveredForgedMessage(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "covered-forged.eml")
	script := filepath.Join("..", "..", "docs", "smoke-signed-mail.sh")
	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(),
		"SMOKE_SIGNED_MAIL_TEST=covered-forged-message",
		"SMOKE_SIGNED_MAIL_TEST_OUT="+outPath,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generate covered forged-header message: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "X-Smoke-Test: 1") {
		t.Fatal("generated covered message is missing X-Smoke-Test: 1")
	}
	if !strings.Contains(string(raw), "X-MIMEFence-Status: clean\r\n") {
		t.Fatal("generated covered message is missing the forged X-MIMEFence-Status header before the body")
	}
	if _, err := message.Parse(raw); err != nil {
		t.Fatalf("parse covered message: %v", err)
	}
}

func runSmokeDKIMCovers(t *testing.T, body, header string) int {
	t.Helper()
	path := filepath.Join(t.TempDir(), "message.eml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join("..", "..", "docs", "smoke-signed-mail.sh")
	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(),
		"SMOKE_SIGNED_MAIL_TEST=dkim-covers",
		"SMOKE_SIGNED_MAIL_TEST_FILE="+path,
		"SMOKE_SIGNED_MAIL_TEST_HEADER="+header,
	)
	err := cmd.Run()
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	t.Fatalf("run smoke script: %v", err)
	return 0
}

func TestSmokeScriptDKIMCoverageCheck(t *testing.T) {
	covered := "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=dkim;\n\th=from:to:subject:X-MIMEFence-Status; bh=abc; b=def\nFrom: a@example.com\nSubject: test\n\nbody\n"
	uncovered := "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=dkim;\n\th=from:to:subject; bh=abc; b=def\nFrom: a@example.com\nSubject: test\n\nbody\n"
	if code := runSmokeDKIMCovers(t, covered, "X-MIMEFence-Status"); code != 0 {
		t.Fatalf("covered h= tag: exit = %d, want 0", code)
	}
	if code := runSmokeDKIMCovers(t, uncovered, "X-MIMEFence-Status"); code != 1 {
		t.Fatalf("uncovered h= tag: exit = %d, want 1", code)
	}
}

func runSmokeWaitMessage(t *testing.T, newDir, subject, moveTo, timeout string) (string, int) {
	t.Helper()
	script := filepath.Join("..", "..", "docs", "smoke-signed-mail.sh")
	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(),
		"SMOKE_SIGNED_MAIL_TEST=wait-message",
		"SMOKE_SIGNED_MAIL_TEST_DIR="+newDir,
		"SMOKE_SIGNED_MAIL_TEST_SUBJECT="+subject,
		"SMOKE_SIGNED_MAIL_TEST_TIMEOUT="+timeout,
	)
	if moveTo != "" {
		cmd.Env = append(cmd.Env, "SMOKE_SIGNED_MAIL_TEST_MOVE_TO="+moveTo)
	}
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return string(out), exitErr.ExitCode()
	}
	t.Fatalf("run smoke script: %v", err)
	return "", 0
}

func TestSmokeScriptWaitForMessageRefindsMovedFile(t *testing.T) {
	maildir := t.TempDir()
	newDir := filepath.Join(maildir, "new")
	curDir := filepath.Join(maildir, "cur")
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(curDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const subject = "MIMEFence wait test"
	if err := os.WriteFile(filepath.Join(newDir, "msg"), []byte("Subject: "+subject+"\n\nbody\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(curDir, "msg")
	out, code := runSmokeWaitMessage(t, newDir, subject, moved, "5")
	if code != 0 {
		t.Fatalf("exit = %d, output = %s", code, out)
	}
	if !strings.Contains(out, moved) {
		t.Fatalf("output = %s, want moved path %s", out, moved)
	}
}

func TestSmokeScriptWaitForMessageFailsWhenMissing(t *testing.T) {
	newDir := filepath.Join(t.TempDir(), "new")
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	out, code := runSmokeWaitMessage(t, newDir, "MIMEFence wait test", "", "0")
	if code != 1 {
		t.Fatalf("exit = %d, want 1, output = %s", code, out)
	}
}

func TestSmokeScriptLocalhostOpenDKIMFailureStillFails(t *testing.T) {
	logBody := "2026-12-30T22:58:32+00:00 ns3086 postfix/smtpd[1676685]: 87EA8C0647DD: client=localhost[127.0.0.1]\n" +
		"2026-12-30T22:58:32+00:00 ns3086 opendkim[3418678]: 87EA8C0647DD: bad signature\n"
	out, code := runSmokeOpenDKIMCheck(t, logBody, "87EA8C0647DD")
	if code != 1 {
		t.Fatalf("exit = %d, want 1, output = %s", code, out)
	}
	if !strings.Contains(out, "OpenDKIM: verification failed") {
		t.Fatalf("failure output = %s", out)
	}
}
