package milter

import (
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/policy"
)

func TestConnectionTimeoutDefaultsAndValidation(t *testing.T) {
	for _, cfg := range []Config{{ReadTimeout: -1}, {IdleTimeout: -1}} {
		if _, err := New(cfg); err == nil {
			t.Fatalf("New(%+v) accepted negative timeout", cfg)
		}
	}
	srv, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if srv.cfg.ReadTimeout != defaultReadTimeout || srv.cfg.IdleTimeout != defaultIdleTimeout {
		t.Fatalf("timeout defaults = read %s idle %s", srv.cfg.ReadTimeout, srv.cfg.IdleTimeout)
	}
	if err := srv.Update(Config{ReadTimeout: 2 * time.Second, IdleTimeout: time.Minute}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	rt := srv.runtime()
	if rt.readTimeout != 2*time.Second || rt.idleTimeout != time.Minute {
		t.Fatalf("runtime timeouts = read %s idle %s", rt.readTimeout, rt.idleTimeout)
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
