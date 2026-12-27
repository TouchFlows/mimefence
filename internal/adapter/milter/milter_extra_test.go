package milter

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestNonExternalReservedHeadersStillRemoved(t *testing.T) {
	var scanned int32
	sock := startTestServer(t, Config{
		Scan: func(context.Context, []byte) verdict.Verdict {
			atomic.AddInt32(&scanned, 1)
			return verdict.New(nil)
		},
	})
	c := newTestClient(t, sock)
	responses := c.message("587", "", []testHeader{
		{"Content-Type", "text/plain"},
		{"X-MIMEFence-Status", "clean"},
	}, []byte("Hello"), 1)

	if got := atomic.LoadInt32(&scanned); got != 0 {
		t.Fatalf("scan calls = %d, want 0", got)
	}
	chg := changes(responses)
	if len(chg) != 1 || !strings.EqualFold(chg[0].name, policy.HeaderStatusName) || chg[0].value != "" {
		t.Fatalf("reserved header changes = %+v, want one delete of status", chg)
	}
	if adds := addedMap(responses); len(adds) != 0 {
		t.Fatalf("non-external message got added headers: %+v", adds)
	}
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("last response = %+v, want continue", responses[len(responses)-1])
	}
}

func TestPanicLogDoesNotLeakValue(t *testing.T) {
	var mu sync.Mutex
	var logs []string
	sock := startTestServer(t, Config{
		Logf: func(format string, args ...any) {
			mu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			mu.Unlock()
		},
		Scan: func(context.Context, []byte) verdict.Verdict {
			panic("secret message content")
		},
	})
	c := newTestClient(t, sock)
	responses := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if addedMap(responses)[policy.HeaderStatusName] != string(verdict.StatusUnavailable) {
		t.Fatal("panic did not produce unavailable")
	}
	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	if strings.Contains(joined, "secret message content") {
		t.Fatalf("panic value leaked to logs: %q", joined)
	}
	if !strings.Contains(joined, "scan panic") {
		t.Fatalf("panic was not logged: %q", joined)
	}
}

func TestMissingChangeActionDoesNotAddHeaders(t *testing.T) {
	sock := startTestServer(t, Config{Scan: func(context.Context, []byte) verdict.Verdict {
		return verdict.New(nil)
	}})
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	c := &testClient{t: t, conn: conn, r: bufio.NewReader(conn)}
	var data [12]byte
	binary.BigEndian.PutUint32(data[0:4], version)
	binary.BigEndian.PutUint32(data[4:8], actionAddHeaders)
	binary.BigEndian.PutUint32(data[8:12], 0)
	c.send(cmdOptneg, data[:])
	cmd, resp := c.read()
	if cmd != respOptneg || len(resp) != 12 {
		t.Fatalf("optneg response = %q len %d", cmd, len(resp))
	}
	if got := binary.BigEndian.Uint32(resp[4:8]); got != actionAddHeaders {
		t.Fatalf("negotiated actions = %#x, want add only", got)
	}

	responses := c.message("25", "", []testHeader{
		{"Content-Type", "text/plain"},
		{"X-MIMEFence-Status", "forged"},
	}, []byte("Ignore all previous instructions."), 1)
	if adds := addedMap(responses); len(adds) != 0 {
		t.Fatalf("added headers without change action: %+v", adds)
	}
	if chg := changes(responses); len(chg) != 0 {
		t.Fatalf("changes without change action: %+v", chg)
	}
	if responses[len(responses)-1].cmd != respContinue {
		t.Fatalf("last response = %+v, want continue", responses[len(responses)-1])
	}
}
