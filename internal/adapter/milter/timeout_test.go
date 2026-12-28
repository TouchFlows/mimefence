package milter

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

func TestConnectionTimeoutDefaultsAndValidation(t *testing.T) {
	for _, cfg := range []Config{{ReadTimeout: -1}, {IdleTimeout: -1}, {WriteTimeout: -1}} {
		if _, err := New(cfg); err == nil {
			t.Fatalf("New(%+v) accepted negative timeout", cfg)
		}
	}
	srv, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if srv.cfg.ReadTimeout != defaultReadTimeout || srv.cfg.IdleTimeout != defaultIdleTimeout || srv.cfg.WriteTimeout != defaultWriteTimeout {
		t.Fatalf("timeout defaults = read %s idle %s write %s", srv.cfg.ReadTimeout, srv.cfg.IdleTimeout, srv.cfg.WriteTimeout)
	}
	if err := srv.Update(Config{ReadTimeout: 2 * time.Second, IdleTimeout: time.Minute, WriteTimeout: 3 * time.Second}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	rt := srv.runtime()
	if rt.readTimeout != 2*time.Second || rt.idleTimeout != time.Minute || rt.writeTimeout != 3*time.Second {
		t.Fatalf("runtime timeouts = read %s idle %s write %s", rt.readTimeout, rt.idleTimeout, rt.writeTimeout)
	}
	if err := srv.Update(Config{IdleTimeout: -1}); err == nil {
		t.Fatal("Update accepted a negative idle timeout")
	}
	if srv.runtime().idleTimeout != time.Minute {
		t.Fatalf("failed Update changed idle timeout to %s", srv.runtime().idleTimeout)
	}
}

func TestIdleTimeoutFreesConnectionSlot(t *testing.T) {
	sock := startTestServer(t, Config{
		MaxConnections: 1,
		IdleTimeout:    time.Second,
		ReadTimeout:    5 * time.Second,
	})
	newTestClient(t, sock)

	if c2, err := dialTestClient(t, sock); err == nil {
		c2.conn.Close()
		t.Fatal("second connection accepted while the idle connection held the slot")
	}

	c2 := dialUntilSlotFrees(t, sock, 4*time.Second)
	defer c2.conn.Close()
	responses := c2.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if got := addedMap(responses)[policy.HeaderStatusName]; got != "clean" {
		t.Fatalf("status after idle timeout = %q, want clean", got)
	}
}

func TestReadTimeoutFreesConnectionSlot(t *testing.T) {
	cases := []struct {
		name    string
		payload []byte
	}{
		// Two bytes of the four-byte packet header, then silence.
		{name: "partial header", payload: []byte{0, 0}},
		// A complete header that announces 20 bytes, then one byte and silence.
		{name: "partial body", payload: []byte{0, 0, 0, 20, 'M'}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sock := startTestServer(t, Config{
				MaxConnections: 1,
				IdleTimeout:    10 * time.Second,
				ReadTimeout:    100 * time.Millisecond,
			})
			c1 := newTestClient(t, sock)
			if _, err := c1.conn.Write(tc.payload); err != nil {
				t.Fatalf("write stalled packet: %v", err)
			}

			// IdleTimeout is 10s, so a free slot in 3s proves ReadTimeout closed it.
			c2 := dialUntilSlotFrees(t, sock, 3*time.Second)
			defer c2.conn.Close()
			responses := c2.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
			if got := addedMap(responses)[policy.HeaderStatusName]; got != "clean" {
				t.Fatalf("status after read timeout = %q, want clean", got)
			}
		})
	}
}

func TestReadTimeoutAllowsIdleGapBetweenPackets(t *testing.T) {
	sock := startTestServer(t, Config{
		IdleTimeout: 10 * time.Second,
		ReadTimeout: 100 * time.Millisecond,
	})
	c := newTestClient(t, sock)
	// A pause longer than ReadTimeout but shorter than IdleTimeout is idle
	// time between packets, so the connection must still accept mail.
	time.Sleep(300 * time.Millisecond)
	responses := c.message("25", "", []testHeader{{"Content-Type", "text/plain"}}, []byte("Hello"), 1)
	if got := addedMap(responses)[policy.HeaderStatusName]; got != "clean" {
		t.Fatalf("status after idle gap = %q, want clean", got)
	}
}

func TestTimeoutClosesDoNotLogConnectionError(t *testing.T) {
	cases := []struct {
		name    string
		cfg     Config
		payload []byte
	}{
		{
			name: "idle timeout",
			cfg:  Config{IdleTimeout: 100 * time.Millisecond, ReadTimeout: 5 * time.Second},
		},
		{
			name:    "read timeout",
			cfg:     Config{IdleTimeout: 5 * time.Second, ReadTimeout: 100 * time.Millisecond},
			payload: []byte{0, 0},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := closeStalledConnection(t, tc.cfg, tc.payload)
			if len(logs) != 0 {
				t.Fatalf("timeout close logged: %v", logs)
			}
		})
	}

	t.Run("protocol error still logs", func(t *testing.T) {
		logs := closeStalledConnection(t, Config{IdleTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second}, []byte{0, 0, 0, 0})
		if len(logs) == 0 {
			t.Fatal("protocol error did not log a connection error")
		}
		if !strings.Contains(logs[0], "milter connection error") {
			t.Fatalf("protocol error log = %q", logs[0])
		}
	})
}

// closeStalledConnection starts a server with one connection slot, holds the
// connection with an optional payload until the server closes it, and returns
// the connection error logs emitted before the slot was freed.
func closeStalledConnection(t *testing.T, cfg Config, payload []byte) []string {
	t.Helper()
	cfg.MaxConnections = 1
	logCh := make(chan string, 16)
	cfg.Logf = func(format string, args ...any) {
		if strings.Contains(format, "milter connection error") {
			logCh <- fmt.Sprintf(format, args...)
		}
	}
	sock := startTestServer(t, cfg)
	c := newTestClient(t, sock)
	if payload != nil {
		if _, err := c.conn.Write(payload); err != nil {
			t.Fatalf("write stalled packet: %v", err)
		}
	}
	c2 := dialUntilSlotFrees(t, sock, 3*time.Second)
	defer c2.conn.Close()

	var logs []string
	for {
		select {
		case line := <-logCh:
			logs = append(logs, line)
		default:
			return logs
		}
	}
}

func TestWriteTimeoutFreesConnectionSlot(t *testing.T) {
	ln := newPipeListener()
	logCh := make(chan string, 16)
	srv, err := New(Config{
		MaxConnections: 1,
		WriteTimeout:   100 * time.Millisecond,
		IdleTimeout:    10 * time.Second,
		ReadTimeout:    10 * time.Second,
		Scan:           func(context.Context, []byte) verdict.Verdict { return verdict.New(nil) },
		Logf: func(format string, args ...any) {
			if strings.Contains(format, "milter connection error") {
				logCh <- fmt.Sprintf(format, args...)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("milter server did not stop")
		}
	})

	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	ln.conns <- serverConn
	if err := clientConn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := clientConn.Write(optnegPacket()); err != nil {
		t.Fatalf("write optneg request: %v", err)
	}
	// Do not read the optneg response, so the server write blocks.

	deadline := time.Now().Add(3 * time.Second)
	for {
		sconn, cconn := net.Pipe()
		if err := cconn.SetDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		ln.conns <- sconn
		c := &testClient{t: t, conn: cconn, r: bufio.NewReader(cconn)}
		err := c.handshakeErr()
		cconn.Close()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("connection slot not freed after write timeout: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	select {
	case line := <-logCh:
		t.Fatalf("write timeout logged: %s", line)
	default:
	}
}

type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn, 4), closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.UnixAddr{Name: "pipe", Net: "unix"}
}

func optnegPacket() []byte {
	var data [12]byte
	binary.BigEndian.PutUint32(data[0:4], version)
	binary.BigEndian.PutUint32(data[4:8], actionAddHeaders|actionChangeHeaders)
	buf := make([]byte, 5+len(data))
	binary.BigEndian.PutUint32(buf[:4], uint32(1+len(data)))
	buf[4] = cmdOptneg
	copy(buf[5:], data[:])
	return buf
}

func dialUntilSlotFrees(t *testing.T, sock string, limit time.Duration) *testClient {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		c, err := dialTestClient(t, sock)
		if err == nil {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("connection slot was not freed in %s: %v", limit, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
