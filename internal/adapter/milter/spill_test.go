package milter

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/telemetry"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestLargeBodySpillsToTempFile(t *testing.T) {
	var captured [][]byte
	scan := func(_ context.Context, raw []byte) verdict.Verdict {
		captured = append(captured, append([]byte(nil), raw...))
		return verdict.New(nil)
	}
	sock := startTestServer(t, Config{Scan: scan})
	c := newTestClient(t, sock)

	big := append(bytes.Repeat([]byte("a"), bodySpillThreshold+1000), []byte("END-MARKER")...)
	headers := []testHeader{{"Content-Type", "text/plain"}}
	responses := c.message("25", "", headers, big, 4)
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("last response = %q, want continue", responses[len(responses)-1].cmd)
	}
	if len(captured) != 1 || !bytes.Contains(captured[0], []byte("END-MARKER")) {
		t.Fatalf("first scan did not receive full spilled body (len %d)", len(captured[0]))
	}

	// The same connection must not keep the spilled body for the next message.
	c.message("25", "", headers, []byte("small second message"), 1)
	if len(captured) != 2 {
		t.Fatalf("scans = %d, want 2", len(captured))
	}
	second := string(captured[1])
	if strings.Contains(second, "END-MARKER") || !strings.Contains(second, "small second message") {
		t.Fatalf("second scan raw = %q", second)
	}
}

func TestHandleBodyEOMSpillReadErrorIsUnavailable(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "spill-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var got telemetry.AuditEvent
	srv, err := New(Config{
		Mode: policy.ModeShadow,
		Scan: func(context.Context, []byte) verdict.Verdict {
			t.Error("scan called with unreadable spilled body")
			return verdict.New(nil)
		},
		AuditLog: func(e telemetry.AuditEvent) { got = e },
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &session{
		server:   srv,
		w:        bufio.NewWriter(io.Discard),
		macros:   map[string]string{"daemon_port": "25"},
		bodyFile: f,
	}
	if err := s.handleBodyEOM(context.Background()); err != nil {
		t.Fatalf("handleBodyEOM: %v", err)
	}
	if got.Status != string(verdict.StatusUnavailable) {
		t.Fatalf("status = %q, want unavailable", got.Status)
	}
}
