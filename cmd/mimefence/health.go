package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"time"
)

const healthUsage = "usage: mimefence health [--socket path]"

func runHealth(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socketFlag := fs.String("socket", "/var/spool/postfix/mimefence/mimefence.sock", "Unix socket path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, healthUsage)
		return 2
	}
	conn, err := net.Dial("unix", *socketFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: health: cannot connect to %s: %v\n", *socketFlag, err)
		return 1
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Send a Milter options-negotiation packet.
	var opt [12]byte
	binary.BigEndian.PutUint32(opt[0:4], 6)
	binary.BigEndian.PutUint32(opt[4:8], 0x1|0x10)
	binary.BigEndian.PutUint32(opt[8:12], 0)
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(len(opt)+1))
	hdr[4] = 'O'
	if _, err := conn.Write(append(hdr[:], opt[:]...)); err != nil {
		fmt.Fprintf(stderr, "mimefence: health: write optneg: %v\n", err)
		return 1
	}

	r := bufio.NewReader(conn)
	var resp [4]byte
	if _, err := io.ReadFull(r, resp[:]); err != nil {
		fmt.Fprintf(stderr, "mimefence: health: read optneg response: %v\n", err)
		return 1
	}
	n := binary.BigEndian.Uint32(resp[:])
	if n < 1 {
		fmt.Fprintln(stderr, "mimefence: health: empty response")
		return 1
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		fmt.Fprintf(stderr, "mimefence: health: read optneg body: %v\n", err)
		return 1
	}
	if buf[0] != 'O' || n != 13 {
		fmt.Fprintf(stderr, "mimefence: health: unexpected response %q\n", buf)
		return 1
	}
	fmt.Fprintln(stdout, "OK: Milter responds on", *socketFlag)
	return 0
}
