package milter

import (
	"bytes"
	"context"
	"strings"
	"testing"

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
