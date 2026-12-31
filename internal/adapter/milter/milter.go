// Package milter implements a Postfix before-queue Milter adapter for
// MIMEFence. It depends on the inspection core and never the reverse.
//
// The adapter handles external inbound mail only. In shadow mode it adds
// informational X-MIMEFence-* headers. In enforce mode it rejects suspicious
// mail that meets the block threshold. In quarantine mode it keeps delivery
// and tags suspicious mail that meets the block threshold for a Sieve rule.
// Suspicious mail below the threshold continues untouched. A scanner error,
// timeout or protocol failure never rejects a message; by default it lets mail continue,
// and unavailable_action=tempfail can defer external mail instead.
package milter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/TouchFlows/mimefence/internal/policy"
	"github.com/TouchFlows/mimefence/internal/telemetry"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

const (
	version = 6

	// smokeTestHeaderName tags automated smoke-test mail for report filtering.
	smokeTestHeaderName = "X-Smoke-Test"

	// MTA -> milter commands.
	cmdAbort   = 'A'
	cmdBody    = 'B'
	cmdConnect = 'C'
	cmdMacro   = 'D'
	cmdBodyEOM = 'E'
	cmdHelo    = 'H'
	cmdQuitNC  = 'K'
	cmdHeader  = 'L'
	cmdMail    = 'M'
	cmdEOH     = 'N'
	cmdOptneg  = 'O'
	cmdQuit    = 'Q'
	cmdRcpt    = 'R'
	cmdData    = 'T'
	cmdUnknown = 'U'

	// Milter -> MTA responses.
	respAddHeader    = 'h'
	respChangeHeader = 'm'
	respContinue     = 'c'
	respReject       = 'r'
	respTempfail     = 't'
	respOptneg       = 'O'

	actionAddHeaders    = 0x00000001
	actionChangeHeaders = 0x00000010

	defaultScanTimeout       = 30 * time.Second
	defaultReadTimeout       = 5 * time.Second
	defaultWriteTimeout      = 5 * time.Second
	defaultIdleTimeout       = 5 * time.Minute
	defaultConnectionTimeout = 2 * time.Minute
	maxPacketSize            = 1 << 20
	maxReservedHeaders       = 64
	maxReservedNames         = 16
	maxDKIMSignedNames       = 64
	// bodySpillThreshold is the buffered body size after which the body is
	// moved to a temp file instead of staying in memory.
	bodySpillThreshold = 1 << 20
)

// ScanFunc inspects one raw RFC 822 message. It returns a verdict; an error
// or panic in the function is handled as unavailable by the adapter.
type ScanFunc func(ctx context.Context, raw []byte) verdict.Verdict

// PostScanEvent is one scanned external message passed to the optional
// PostScan hook after the Milter response was flushed. Raw must not be
// retained by the hook without making a copy.
type PostScanEvent struct {
	QueueID string
	Raw     []byte
	Verdict verdict.Verdict
}

// PostScanFunc observes a scanned message after the Milter response is sent.
// It has no return value, so it cannot change the verdict, headers or decision.
type PostScanFunc func(PostScanEvent)

// Config controls the Milter server.
type Config struct {
	// Socket is the Unix socket path used by Run. Serve uses the listener it
	// is given.
	Socket string
	// Mode is "shadow", "enforce" or "quarantine". An empty mode defaults to
	// "shadow".
	Mode string
	// RecipientPolicies are ordered per-recipient rules. The first matching
	// rule wins for a recipient; across recipients the most restrictive mode
	// wins. An empty mode/skip means do not scan that recipient.
	RecipientPolicies []policy.RecipientRule
	// ScanTimeout bounds one whole scan. Zero uses 30s.
	ScanTimeout time.Duration
	// ReadTimeout bounds the time to finish one Milter packet after its first
	// byte arrives. Zero uses 5s.
	ReadTimeout time.Duration
	// IdleTimeout bounds the wait for the first byte of the next packet on a
	// connection. Zero uses 5m.
	IdleTimeout time.Duration
	// WriteTimeout bounds the time to send one Milter response. Zero uses 5s.
	WriteTimeout time.Duration
	// MaxMessageBytes bounds buffered message bytes. Zero uses 64 MiB.
	MaxMessageBytes int
	// MaxConnections bounds concurrent Milter connections. Zero uses 64.
	MaxConnections int
	// ConnectionTimeout bounds inactivity while reading or writing one Milter
	// packet. Zero uses 2 minutes.
	ConnectionTimeout time.Duration
	// UnavailableAction is "continue" (default, fail-open) or "tempfail" when
	// a scanned external message has an unavailable verdict.
	UnavailableAction string
	// Scan is the inspection function. A nil Scan returns unavailable.
	Scan ScanFunc
	// Ready is called once the socket is listening. It is used to notify
	// systemd (sd_notify) that the service can accept connections.
	Ready func()
	// Logf receives safe operational logs. Message content is never logged.
	Logf func(format string, args ...any)
	// BlockMinSeverity is the minimum finding severity that blocks mail in
	// enforce mode or marks it for quarantine in quarantine mode: "medium"
	// (default, so any finding blocks) or "high".
	BlockMinSeverity string
	// BlockRules limits blocking and quarantine to these rule IDs. Empty
	// allows all rules.
	BlockRules []string
	// AuditLog receives one structured audit record per handled message. Nil
	// disables audit logging. Message body content is not included; finding
	// details carry only a short redacted evidence excerpt. Custom callbacks
	// must be safe for concurrent use: they are called from one goroutine per
	// connection.
	AuditLog func(telemetry.AuditEvent)
	// PostScan is called after the Milter response was flushed for scanned
	// external mail. Nil disables it. It is observational only and must not
	// block: it runs after the response but still on the connection goroutine.
	PostScan PostScanFunc
}

// Server is a Milter server.
type Server struct {
	cfg     Config
	metrics metrics
	rt      atomic.Pointer[runtimeConfig]
}

// runtimeConfig holds the settings that can change on reload. Sessions read a
// snapshot so a reload never tears one message.
type runtimeConfig struct {
	mode              string
	recipientPolicies []policy.RecipientRule
	scanTimeout       time.Duration
	readTimeout       time.Duration
	writeTimeout      time.Duration
	idleTimeout       time.Duration
	maxMessageBytes   int
	maxConnections    int
	connectionTimeout time.Duration
	unavailableAction string
	blockMinSeverity  string
	blockRules        []string
}

func runtimeFrom(cfg Config) *runtimeConfig {
	return &runtimeConfig{
		mode:              cfg.Mode,
		recipientPolicies: append([]policy.RecipientRule(nil), cfg.RecipientPolicies...),
		scanTimeout:       cfg.ScanTimeout,
		readTimeout:       cfg.ReadTimeout,
		writeTimeout:      cfg.WriteTimeout,
		idleTimeout:       cfg.IdleTimeout,
		maxMessageBytes:   cfg.MaxMessageBytes,
		maxConnections:    cfg.MaxConnections,
		connectionTimeout: cfg.ConnectionTimeout,
		unavailableAction: cfg.UnavailableAction,
		blockMinSeverity:  cfg.BlockMinSeverity,
		blockRules:        append([]string(nil), cfg.BlockRules...),
	}
}

func (s *Server) runtime() *runtimeConfig {
	return s.rt.Load()
}

// Update replaces the reloadable settings. Static settings such as the
// socket, scanner and logging callbacks stay as configured at startup.
func (s *Server) Update(cfg Config) error {
	if err := normalizeConfig(&cfg); err != nil {
		return err
	}
	s.rt.Store(runtimeFrom(cfg))
	return nil
}

// scanDurationBucketsMs are the upper bounds of the scan-duration histogram
// in milliseconds. The last bucket is always +Inf.
var scanDurationBucketsMs = []float64{10, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000}

const scanDurationBucketCount = 11 // len(scanDurationBucketsMs) + 1

type ruleMatchKey struct {
	mode   string
	ruleID string
}

type decisionKey struct {
	mode     string
	decision string
}

// metrics holds atomic counters for server observations and a mutex-protected
// set of labeled counters.
type metrics struct {
	scans           uint64
	clean           uint64
	suspicious      uint64
	unavailable     uint64
	rejected        uint64
	quarantined     uint64
	tempfailed      uint64
	durationCount   uint64
	durationSumMs   uint64
	durationBuckets [scanDurationBucketCount]uint64

	mu          sync.Mutex
	ruleMatches map[ruleMatchKey]uint64
	decisions   map[decisionKey]uint64
}

// DurationBucket is one scan-duration histogram bucket.
type DurationBucket struct {
	UpperBoundMs float64
	Count        uint64
}

// RuleMatchCount is one mode/rule match counter.
type RuleMatchCount struct {
	Mode   string
	RuleID string
	Count  uint64
}

// DecisionCount is one mode/decision counter.
type DecisionCount struct {
	Mode     string
	Decision string
	Count    uint64
}

// Metrics is a snapshot of server counters.
type Metrics struct {
	Scans           uint64
	Clean           uint64
	Suspicious      uint64
	Unavailable     uint64
	Rejected        uint64
	Quarantined     uint64
	Tempfailed      uint64
	DurationCount   uint64
	DurationSumMs   uint64
	DurationBuckets []DurationBucket
	RuleMatches     []RuleMatchCount
	Decisions       []DecisionCount
}

// recordDuration adds one scan duration to the histogram.
func (s *Server) recordDuration(d time.Duration) {
	ms := d.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	s.srvBucketsAdd(ms)
}

func (s *Server) srvBucketsAdd(ms int64) {
	idx := 0
	for idx < len(scanDurationBucketsMs) && float64(ms) > scanDurationBucketsMs[idx] {
		idx++
	}
	atomic.AddUint64(&s.metrics.durationCount, 1)
	atomic.AddUint64(&s.metrics.durationSumMs, uint64(ms))
	atomic.AddUint64(&s.metrics.durationBuckets[idx], 1)
}

// New validates cfg and returns a server.
func New(cfg Config) (*Server, error) {
	if err := normalizeConfig(&cfg); err != nil {
		return nil, err
	}
	srv := &Server{cfg: cfg, metrics: metrics{
		ruleMatches: make(map[ruleMatchKey]uint64),
		decisions:   make(map[decisionKey]uint64),
	}}
	srv.rt.Store(runtimeFrom(cfg))
	return srv, nil
}

func normalizeConfig(cfg *Config) error {
	if cfg.Mode == "" {
		cfg.Mode = policy.ModeShadow
	}
	if !policy.ValidMode(cfg.Mode) {
		return fmt.Errorf("unsupported milter mode %q", cfg.Mode)
	}
	for i, rp := range cfg.RecipientPolicies {
		if strings.TrimSpace(rp.Pattern) == "" {
			return fmt.Errorf("recipient policy %d: pattern must not be empty", i)
		}
		if !policy.ValidRecipientMode(rp.Mode) {
			return fmt.Errorf("invalid recipient mode %q for pattern %q", rp.Mode, rp.Pattern)
		}
		if rp.BlockMinSeverity != "" && rp.BlockMinSeverity != string(verdict.SeverityMedium) && rp.BlockMinSeverity != string(verdict.SeverityHigh) {
			return fmt.Errorf("invalid recipient block severity %q for pattern %q", rp.BlockMinSeverity, rp.Pattern)
		}
	}
	if cfg.ScanTimeout < 0 {
		return fmt.Errorf("scan timeout must be > 0, got %s", cfg.ScanTimeout)
	}
	if cfg.ScanTimeout == 0 {
		cfg.ScanTimeout = defaultScanTimeout
	}
	if cfg.ReadTimeout < 0 {
		return fmt.Errorf("read timeout must be > 0, got %s", cfg.ReadTimeout)
	}
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = defaultReadTimeout
	}
	if cfg.IdleTimeout < 0 {
		return fmt.Errorf("idle timeout must be > 0, got %s", cfg.IdleTimeout)
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}
	if cfg.WriteTimeout < 0 {
		return fmt.Errorf("write timeout must be > 0, got %s", cfg.WriteTimeout)
	}
	if cfg.WriteTimeout == 0 {
		cfg.WriteTimeout = defaultWriteTimeout
	}
	if cfg.MaxMessageBytes < 0 {
		return fmt.Errorf("max message bytes must be > 0, got %d", cfg.MaxMessageBytes)
	}
	if cfg.MaxMessageBytes == 0 {
		cfg.MaxMessageBytes = policy.DefaultMilterMaxMessageBytes
	}
	if cfg.MaxConnections < 0 {
		return fmt.Errorf("max connections must be > 0, got %d", cfg.MaxConnections)
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = policy.DefaultMilterMaxConnections
	}
	if cfg.ConnectionTimeout < 0 {
		return fmt.Errorf("connection timeout must be > 0, got %s", cfg.ConnectionTimeout)
	}
	if cfg.ConnectionTimeout == 0 {
		cfg.ConnectionTimeout = defaultConnectionTimeout
	}
	if cfg.UnavailableAction == "" {
		cfg.UnavailableAction = policy.UnavailableContinue
	}
	if !policy.ValidUnavailableAction(cfg.UnavailableAction) {
		return fmt.Errorf("unavailable action must be continue or tempfail, got %q", cfg.UnavailableAction)
	}
	if cfg.BlockMinSeverity == "" {
		cfg.BlockMinSeverity = string(verdict.SeverityMedium)
	}
	if cfg.BlockMinSeverity != string(verdict.SeverityMedium) && cfg.BlockMinSeverity != string(verdict.SeverityHigh) {
		return fmt.Errorf("block min severity must be medium or high, got %q", cfg.BlockMinSeverity)
	}
	if cfg.Scan == nil {
		cfg.Scan = func(context.Context, []byte) verdict.Verdict {
			return verdict.Unavailable()
		}
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.AuditLog == nil {
		cfg.AuditLog = func(telemetry.AuditEvent) {}
	}
	return nil
}

// Metrics returns a snapshot of server counters.
func (s *Server) Metrics() Metrics {
	buckets := make([]DurationBucket, 0, scanDurationBucketCount)
	for i, bound := range scanDurationBucketsMs {
		buckets = append(buckets, DurationBucket{UpperBoundMs: bound, Count: atomic.LoadUint64(&s.metrics.durationBuckets[i])})
	}
	buckets = append(buckets, DurationBucket{UpperBoundMs: math.Inf(1), Count: atomic.LoadUint64(&s.metrics.durationBuckets[scanDurationBucketCount-1])})

	s.metrics.mu.Lock()
	ruleMatches := make([]RuleMatchCount, 0, len(s.metrics.ruleMatches))
	for key, count := range s.metrics.ruleMatches {
		ruleMatches = append(ruleMatches, RuleMatchCount{Mode: key.mode, RuleID: key.ruleID, Count: count})
	}
	decisions := make([]DecisionCount, 0, len(s.metrics.decisions))
	for key, count := range s.metrics.decisions {
		decisions = append(decisions, DecisionCount{Mode: key.mode, Decision: key.decision, Count: count})
	}
	s.metrics.mu.Unlock()
	sort.Slice(ruleMatches, func(i, j int) bool {
		if ruleMatches[i].Mode != ruleMatches[j].Mode {
			return ruleMatches[i].Mode < ruleMatches[j].Mode
		}
		return ruleMatches[i].RuleID < ruleMatches[j].RuleID
	})
	sort.Slice(decisions, func(i, j int) bool {
		if decisions[i].Mode != decisions[j].Mode {
			return decisions[i].Mode < decisions[j].Mode
		}
		return decisions[i].Decision < decisions[j].Decision
	})
	return Metrics{
		Scans:           atomic.LoadUint64(&s.metrics.scans),
		Clean:           atomic.LoadUint64(&s.metrics.clean),
		Suspicious:      atomic.LoadUint64(&s.metrics.suspicious),
		Unavailable:     atomic.LoadUint64(&s.metrics.unavailable),
		Rejected:        atomic.LoadUint64(&s.metrics.rejected),
		Quarantined:     atomic.LoadUint64(&s.metrics.quarantined),
		Tempfailed:      atomic.LoadUint64(&s.metrics.tempfailed),
		DurationCount:   atomic.LoadUint64(&s.metrics.durationCount),
		DurationSumMs:   atomic.LoadUint64(&s.metrics.durationSumMs),
		DurationBuckets: buckets,
		RuleMatches:     ruleMatches,
		Decisions:       decisions,
	}
}

func (s *Server) recordScanMetrics(mode, decision string, findings []verdict.Finding) {
	seen := make(map[string]struct{}, len(findings))
	for _, finding := range findings {
		if ruleID := metricRuleID(finding.RuleID); ruleID != "" {
			seen[ruleID] = struct{}{}
		}
	}
	s.metrics.mu.Lock()
	defer s.metrics.mu.Unlock()
	s.metrics.decisions[decisionKey{mode: mode, decision: decision}]++
	for ruleID := range seen {
		s.metrics.ruleMatches[ruleMatchKey{mode: mode, ruleID: ruleID}]++
	}
}

// metricRuleID keeps rule-ID labels short and printable. Custom scanners could
// return arbitrary strings; normal scanner IDs are unchanged.
func metricRuleID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range id {
		if b.Len() >= 64 {
			break
		}
		if r < 0x20 || r == 0x7f || r > 0x7e {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Run listens on Config.Socket, serves until ctx is done, and removes the
// socket file on exit.
func (s *Server) Run(ctx context.Context) error {
	ln, err := s.listen()
	if err != nil {
		return err
	}
	defer os.Remove(s.cfg.Socket)
	if s.cfg.Ready != nil {
		s.cfg.Ready()
	}
	return s.Serve(ctx, ln)
}

func (s *Server) listen() (net.Listener, error) {
	if strings.TrimSpace(s.cfg.Socket) == "" {
		return nil, errors.New("milter socket path is empty")
	}
	if dir := filepath.Dir(s.cfg.Socket); dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create milter socket directory: %w", err)
		}
	}
	if fi, err := os.Lstat(s.cfg.Socket); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("milter socket path %s exists and is not a socket", s.cfg.Socket)
		}
		if err := os.Remove(s.cfg.Socket); err != nil {
			return nil, fmt.Errorf("remove stale milter socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("check milter socket path: %w", err)
	}
	ln, err := net.Listen("unix", s.cfg.Socket)
	if err != nil {
		return nil, fmt.Errorf("listen on milter socket: %w", err)
	}
	if err := os.Chmod(s.cfg.Socket, 0o660); err != nil {
		ln.Close()
		return nil, fmt.Errorf("set milter socket permissions: %w", err)
	}
	return ln, nil
}

// Serve accepts Milter connections on ln until ctx is done. Active
// connections are closed on shutdown so Postfix falls back to its default
// action (accept).
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	defer ln.Close()

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		conns = make(map[net.Conn]bool)
	)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			ln.Close()
			mu.Lock()
			for c := range conns {
				c.Close()
			}
			mu.Unlock()
		case <-done:
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				wg.Wait()
				return nil
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			wg.Wait()
			return err
		}
		mu.Lock()
		if ctx.Err() != nil {
			mu.Unlock()
			conn.Close()
			continue
		}
		if limit := s.runtime().maxConnections; len(conns) >= limit {
			mu.Unlock()
			conn.Close()
			s.cfg.Logf("connection limit reached (%d); closing new connection", limit)
			continue
		}
		conns[conn] = true
		mu.Unlock()
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() {
				mu.Lock()
				delete(conns, c)
				mu.Unlock()
				c.Close()
			}()
			s.handle(ctx, c)
		}(conn)
	}
}

func (s *Server) handle(ctx context.Context, conn net.Conn) {
	sess := &session{
		server:     s,
		conn:       conn,
		r:          bufio.NewReaderSize(conn, 64*1024),
		w:          bufio.NewWriterSize(conn, 64*1024),
		macros:     make(map[string]string),
		reserved:   make(map[string]reservedHeader),
		dkimSigned: make(map[string]bool),
	}
	defer sess.closeBodyFile()
	if err := sess.run(ctx); err != nil && !isNormalClose(err) {
		s.cfg.Logf("milter connection error: %v", err)
	}
}

var (
	errIdleTimeout  = errors.New("idle timeout")
	errReadTimeout  = errors.New("read timeout")
	errWriteTimeout = errors.New("write timeout")
)

func isNormalClose(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, errIdleTimeout) ||
		errors.Is(err, errReadTimeout) ||
		errors.Is(err, errWriteTimeout)
}

type header struct {
	name  string
	value string
}

type reservedHeader struct {
	name  string
	count int
}

type session struct {
	server *Server
	conn   net.Conn
	r      *bufio.Reader
	w      *bufio.Writer

	negotiated bool
	actions    uint32
	macros     map[string]string
	recipients []string

	headers          []header
	reserved         map[string]reservedHeader
	reservedTracked  int
	reservedOverflow bool
	dkimSigned       map[string]bool
	body             bytes.Buffer
	bodyFile         *os.File
	bodyFilePath     string
	buffered         int
	tooLarge         bool
	smokeTest        bool
	loopbackClient   bool
}

func (s *session) run(ctx context.Context) error {
	for {
		cmd, data, err := s.readPacket()
		if err != nil {
			return err
		}
		if !s.negotiated {
			if cmd != cmdOptneg {
				return fmt.Errorf("expected options negotiation, got command %q", cmd)
			}
			if err := s.handleOptneg(data); err != nil {
				return err
			}
			continue
		}
		switch cmd {
		case cmdOptneg:
			if err := s.handleOptneg(data); err != nil {
				return err
			}
		case cmdMacro:
			s.handleMacro(data)
		case cmdConnect:
			s.loopbackClient = isLoopbackConnect(data)
			if err := s.respondContinue(); err != nil {
				return err
			}
		case cmdHelo, cmdData, cmdUnknown:
			if err := s.respondContinue(); err != nil {
				return err
			}
		case cmdMail:
			s.resetMessage()
			if err := s.respondContinue(); err != nil {
				return err
			}
		case cmdRcpt:
			s.handleRcpt(data)
			if err := s.respondContinue(); err != nil {
				return err
			}
		case cmdHeader:
			s.handleHeader(data)
			if err := s.respondContinue(); err != nil {
				return err
			}
		case cmdEOH:
			if err := s.respondContinue(); err != nil {
				return err
			}
		case cmdBody:
			if !s.tooLarge {
				if s.addBytes(len(data)) {
					s.writeBody(data)
				} else {
					s.headers = nil
					s.body = bytes.Buffer{}
					s.closeBodyFile()
				}
			}
			if err := s.respondContinue(); err != nil {
				return err
			}
		case cmdBodyEOM:
			if err := s.handleBodyEOM(ctx); err != nil {
				return err
			}
		case cmdAbort:
			s.resetMessage()
			s.clearMessageMacros()
		case cmdQuitNC:
			s.resetMessage()
			s.macros = make(map[string]string)
		case cmdQuit:
			return nil
		default:
			return fmt.Errorf("unexpected milter command %q", cmd)
		}
	}
}

func (s *session) readPacket() (byte, []byte, error) {
	rt := s.server.runtime()
	idle := rt.idleTimeout
	read := rt.readTimeout
	if rt.connectionTimeout > 0 {
		if idle <= 0 || rt.connectionTimeout < idle {
			idle = rt.connectionTimeout
		}
		if read <= 0 || rt.connectionTimeout < read {
			read = rt.connectionTimeout
		}
	}
	var hdr [4]byte
	if s.conn != nil {
		if err := s.conn.SetReadDeadline(time.Now().Add(idle)); err != nil {
			return 0, nil, err
		}
	}
	if _, err := io.ReadFull(s.r, hdr[:1]); err != nil {
		if isTimeout(err) {
			return 0, nil, fmt.Errorf("%w after %s", errIdleTimeout, idle)
		}
		return 0, nil, err
	}
	if s.conn != nil {
		if err := s.conn.SetReadDeadline(time.Now().Add(read)); err != nil {
			return 0, nil, err
		}
	}
	if _, err := io.ReadFull(s.r, hdr[1:]); err != nil {
		if isTimeout(err) {
			return 0, nil, fmt.Errorf("%w after %s", errReadTimeout, read)
		}
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < 1 || n > maxPacketSize {
		return 0, nil, fmt.Errorf("invalid milter packet length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(s.r, buf); err != nil {
		if isTimeout(err) {
			return 0, nil, fmt.Errorf("%w after %s", errReadTimeout, read)
		}
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func writeTimeoutFor(rt *runtimeConfig) time.Duration {
	timeout := rt.writeTimeout
	if rt.connectionTimeout > 0 && (timeout <= 0 || rt.connectionTimeout < timeout) {
		timeout = rt.connectionTimeout
	}
	return timeout
}

func (s *session) writePacket(cmd byte, data []byte) error {
	rt := s.server.runtime()
	timeout := writeTimeoutFor(rt)
	if s.conn != nil {
		if err := s.conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
	}
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(len(data)+1))
	hdr[4] = cmd
	if _, err := s.w.Write(hdr[:]); err != nil {
		return wrapWriteTimeout(err, timeout)
	}
	if len(data) > 0 {
		if _, err := s.w.Write(data); err != nil {
			return wrapWriteTimeout(err, timeout)
		}
	}
	return nil
}

func wrapWriteTimeout(err error, timeout time.Duration) error {
	if isTimeout(err) {
		return fmt.Errorf("%w after %s", errWriteTimeout, timeout)
	}
	return err
}

func (s *session) flush() error {
	rt := s.server.runtime()
	timeout := writeTimeoutFor(rt)
	if s.conn != nil {
		if err := s.conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
	}
	if err := s.w.Flush(); err != nil {
		return wrapWriteTimeout(err, timeout)
	}
	return nil
}

func (s *session) respondContinue() error {
	if err := s.writePacket(respContinue, nil); err != nil {
		return err
	}
	return s.flush()
}

func (s *session) handleOptneg(data []byte) error {
	if len(data) < 12 {
		return errors.New("short options negotiation packet")
	}
	mtaversion := binary.BigEndian.Uint32(data[0:4])
	mtaActions := binary.BigEndian.Uint32(data[4:8])

	negotiatedVersion := uint32(version)
	if mtaversion < negotiatedVersion {
		negotiatedVersion = mtaversion
	}
	s.actions = (actionAddHeaders | actionChangeHeaders) & mtaActions
	s.negotiated = true

	var payload [12]byte
	binary.BigEndian.PutUint32(payload[0:4], negotiatedVersion)
	binary.BigEndian.PutUint32(payload[4:8], s.actions)
	binary.BigEndian.PutUint32(payload[8:12], 0)
	if err := s.writePacket(respOptneg, payload[:]); err != nil {
		return err
	}
	return s.flush()
}

func (s *session) handleMacro(data []byte) {
	if len(data) < 2 {
		return
	}
	// data[0] is the command code the macros apply to. The remaining bytes
	// are alternating NUL-terminated names and values.
	parts := bytes.Split(data[1:], []byte{0})
	for i := 0; i+1 < len(parts); i += 2 {
		name := strings.TrimSpace(string(parts[i]))
		if name == "" {
			continue
		}
		if strings.HasPrefix(name, "{") && strings.HasSuffix(name, "}") {
			name = name[1 : len(name)-1]
		}
		s.macros[name] = string(parts[i+1])
	}
}

func (s *session) handleHeader(data []byte) {
	i := bytes.IndexByte(data, 0)
	if i < 0 {
		return
	}
	name := string(data[:i])
	value := ""
	if j := bytes.IndexByte(data[i+1:], 0); j >= 0 {
		value = string(data[i+1 : i+1+j])
	} else {
		value = string(data[i+1:])
	}
	if name == "" {
		return
	}
	if s.loopbackClient && strings.EqualFold(strings.TrimSpace(name), smokeTestHeaderName) && strings.TrimSpace(value) == "1" {
		s.smokeTest = true
	}
	if policy.IsMIMEFenceHeader(name) {
		s.trackReserved(name)
	}
	if strings.EqualFold(strings.TrimSpace(name), "DKIM-Signature") {
		s.trackDKIMSignature(value)
	}
	if s.tooLarge {
		return
	}
	if s.addBytes(len(name) + len(value) + 4) {
		s.headers = append(s.headers, header{name: name, value: value})
		return
	}
	s.headers = nil
	s.body = bytes.Buffer{}
}

// trackDKIMSignature records the reserved header names listed in a
// DKIM-Signature h= tag. Tracking works even after the message exceeds the
// buffer limit and buffered headers are dropped, so enforce and quarantine
// modes still reject a DKIM-covered spoofed reserved header on oversized mail.
func (s *session) trackDKIMSignature(value string) {
	if s.dkimSigned == nil {
		s.dkimSigned = make(map[string]bool)
	}
	for _, tag := range strings.Split(value, ";") {
		name, tagValue, ok := strings.Cut(tag, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "h") {
			continue
		}
		for _, entry := range strings.Split(tagValue, ":") {
			entry = strings.ToLower(strings.Join(strings.Fields(entry), ""))
			if !policy.IsMIMEFenceHeader(entry) {
				continue
			}
			if len(s.dkimSigned) >= maxDKIMSignedNames {
				return
			}
			s.dkimSigned[entry] = true
		}
	}
}

// trackReserved keeps only bounded per-name counts, so oversized messages with
// many sender-supplied reserved headers cannot keep growing session memory.
func (s *session) trackReserved(name string) {
	if s.reservedOverflow {
		return
	}
	key := strings.ToLower(strings.TrimSpace(name))
	info, ok := s.reserved[key]
	if (!ok && len(s.reserved) >= maxReservedNames) || s.reservedTracked >= maxReservedHeaders {
		s.reservedOverflow = true
		return
	}
	if !ok {
		info = reservedHeader{name: name}
	}
	info.count++
	s.reserved[key] = info
	s.reservedTracked++
}

// isLoopbackConnect reports whether a Milter CONNECT packet names a loopback
// client address. The client address comes from the MTA, not from headers, so
// remote senders cannot claim it. The address is the NUL-terminated string
// after the hostname, one-byte address family and two-byte port.
func isLoopbackConnect(data []byte) bool {
	i := bytes.IndexByte(data, 0)
	if i < 0 {
		return false
	}
	rest := data[i+1:]
	if len(rest) < 3 {
		return false
	}
	rest = rest[3:]
	if j := bytes.IndexByte(rest, 0); j >= 0 {
		rest = rest[:j]
	}
	addr := strings.TrimSpace(string(rest))
	addr = strings.TrimPrefix(addr, "[")
	addr = strings.TrimSuffix(addr, "]")
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

func (s *session) handleBodyEOM(ctx context.Context) error {
	rt := s.server.runtime()
	boundary := policy.Boundary{
		DaemonPort: s.macros["daemon_port"],
		AuthAuthen: s.macros["auth_authen"],
		AuthType:   s.macros["auth_type"],
	}
	external := policy.ExternalInbound(boundary)
	mode := ""
	blockMinSeverity := rt.blockMinSeverity
	blockRules := rt.blockRules
	if external {
		resolved := s.effectivePolicy(rt)
		mode = resolved.Mode
		blockMinSeverity = resolved.BlockMinSeverity
		blockRules = resolved.BlockRules
	}
	scan := external && mode != "" && mode != policy.ModeSkip
	recipients := append([]string(nil), s.recipients...)
	queueID := s.macros["i"]

	var (
		v              verdict.Verdict
		elapsed        time.Duration
		rawForPostScan []byte
	)
	if scan {
		if s.tooLarge {
			s.server.cfg.Logf("message exceeds %d byte limit; scan skipped", rt.maxMessageBytes)
			v = verdict.Unavailable()
		} else if raw, err := s.rawMessage(); err != nil {
			s.server.cfg.Logf("build raw message: %v", err)
			v = verdict.Unavailable()
		} else {
			rawForPostScan = raw
			start := time.Now()
			v = s.scan(ctx, raw)
			elapsed = time.Since(start)
			s.server.recordDuration(elapsed)
		}
	}

	// Always remove sender-supplied reserved headers when the MTA allows it,
	// even for mail that is not scanned. If removal is not possible, do not add
	// our own headers: leaving a spoofed header next to a valid result is worse.
	// A reserved header covered by a DKIM-Signature h= tag cannot be removed
	// without breaking the signature. In enforce and quarantine modes, external
	// mail with such a header is rejected, so a forged value never reaches Sieve
	// or the mailbox. Shadow mode never changes delivery, and non-external mail
	// is not rejected: the covered header is kept and no result headers are added.
	canAdd := true
	headersAdded := false
	dkimCovered := s.dkimCoveredReservedHeaders()
	rejectDKIMCovered := len(dkimCovered) > 0 &&
		(mode == policy.ModeEnforce || mode == policy.ModeQuarantine)
	if rejectDKIMCovered {
		canAdd = false
		s.server.cfg.Logf("rejecting external mail with sender-supplied %s header covered by DKIM signature", policy.HeaderPrefix)
	} else if s.actions&actionChangeHeaders != 0 {
		if err := s.writeDeleteReservedHeaders(dkimCovered); err != nil {
			return err
		}
		if len(dkimCovered) > 0 {
			canAdd = false
			s.server.cfg.Logf("sender-supplied %s header is covered by DKIM signature; result headers not added", policy.HeaderPrefix)
		}
	} else if len(s.reserved) > 0 {
		canAdd = false
		s.server.cfg.Logf("cannot remove sender-supplied %s headers: MTA did not grant change-header action", policy.HeaderPrefix)
	}
	if s.reservedOverflow {
		canAdd = false
		s.server.cfg.Logf("too many sender-supplied %s headers; result headers not added", policy.HeaderPrefix)
	}
	// Decide delivery before adding headers so the Decision header and the
	// audit record agree with the actual Milter response.
	tempfail := scan && v.Status == verdict.StatusUnavailable && rt.unavailableAction == policy.UnavailableTempfail
	decision := policy.DecisionContinue
	if rejectDKIMCovered {
		decision = policy.DecisionReject
	} else if scan {
		if tempfail {
			decision = policy.DecisionTempfail
		} else {
			blocked := v.Status == verdict.StatusSuspicious && policy.ShouldBlock(v.Findings, blockMinSeverity, blockRules)
			decision = policy.DecisionFor(mode, v, blocked)
		}
	}
	if scan && !tempfail && canAdd && s.actions&actionAddHeaders != 0 {
		for _, h := range policy.HeadersForMode(mode, v, decision) {
			if err := s.writeAddHeader(h.Name, h.Value); err != nil {
				return err
			}
		}
		headersAdded = true
	}
	if scan {
		s.server.cfg.Logf("scan queue=%q status=%s decision=%s findings=%d duration_ms=%d mode=%s",
			s.macros["i"], v.Status, decision, len(v.Findings), elapsed.Milliseconds(), mode)
		atomic.AddUint64(&s.server.metrics.scans, 1)
		switch v.Status {
		case verdict.StatusClean:
			atomic.AddUint64(&s.server.metrics.clean, 1)
		case verdict.StatusSuspicious:
			atomic.AddUint64(&s.server.metrics.suspicious, 1)
		case verdict.StatusUnavailable:
			atomic.AddUint64(&s.server.metrics.unavailable, 1)
		}
		s.server.recordScanMetrics(mode, decision, v.Findings)
	}
	// Apply the decision. Enforce mode rejects only suspicious mail that meets
	// the block threshold. Quarantine mode keeps delivery and sets Decision
	// quarantine only for suspicious mail that meets the block threshold, so a
	// Sieve rule moves that mail to a quarantine folder. Mail below the threshold
	// gets Decision continue. Everything else continues; an unavailable scan can
	// optionally be deferred with DecisionTempfail.
	switch decision {
	case policy.DecisionTempfail:
		atomic.AddUint64(&s.server.metrics.tempfailed, 1)
		if err := s.writePacket(respTempfail, nil); err != nil {
			return err
		}
	case policy.DecisionReject:
		atomic.AddUint64(&s.server.metrics.rejected, 1)
		if err := s.writePacket(respReject, nil); err != nil {
			return err
		}
	case policy.DecisionQuarantine:
		atomic.AddUint64(&s.server.metrics.quarantined, 1)
		if err := s.writePacket(respContinue, nil); err != nil {
			return err
		}
	default:
		if err := s.writePacket(respContinue, nil); err != nil {
			return err
		}
	}
	event := telemetry.AuditEvent{
		QueueID:      queueID,
		External:     external,
		Smoke:        s.smokeTest,
		Mode:         mode,
		Recipients:   recipients,
		Scanned:      scan,
		Decision:     decision,
		HeadersAdded: headersAdded,
	}
	if scan {
		event.Status = string(v.Status)
		event.Findings = len(v.Findings)
		event.Rules = policy.RuleList(v.Findings)
		event.MaxSeverity = policy.MaxSeverity(v.Findings)
		event.FindingDetails = auditFindingDetails(v.Findings)
		event.Scripts = v.Scripts
		if v.Classifier != nil && len(v.Classifier.Scores) > 0 {
			event.Scores = make(map[string]float64, len(v.Classifier.Scores))
			for name, score := range v.Classifier.Scores {
				event.Scores[name] = score
			}
		}
		event.DurationMs = elapsed.Milliseconds()
	}
	s.server.cfg.AuditLog(event)

	if err := s.flush(); err != nil {
		return err
	}
	if scan && rawForPostScan != nil && s.server.cfg.PostScan != nil {
		s.runPostScan(PostScanEvent{QueueID: queueID, Raw: rawForPostScan, Verdict: v})
	}

	s.resetMessage()
	s.clearMessageMacros()
	return nil
}

func (s *session) runPostScan(ev PostScanEvent) {
	defer func() {
		if r := recover(); r != nil {
			// Log only the panic type: the value may contain message content.
			s.server.cfg.Logf("post-scan hook panic (%T)", r)
		}
	}()
	s.server.cfg.PostScan(ev)
}

// auditFindingDetails returns the unique rule ID and severity pairs for an
// audit event, with a short redacted evidence excerpt. The report simulation
// uses the rule IDs and severities to apply the per-finding block check that
// the Milter uses.
func auditFindingDetails(findings []verdict.Finding) []telemetry.AuditFinding {
	if len(findings) == 0 {
		return nil
	}
	type key struct {
		ruleID   string
		severity string
	}
	index := make(map[key]int, len(findings))
	out := make([]telemetry.AuditFinding, 0, len(findings))
	for _, f := range findings {
		k := key{ruleID: f.RuleID, severity: string(f.Severity)}
		evidence := telemetry.RedactEvidence(f.Evidence)
		if i, ok := index[k]; ok {
			if out[i].Evidence == "" {
				out[i].Evidence = evidence
			}
			continue
		}
		index[k] = len(out)
		out = append(out, telemetry.AuditFinding{RuleID: f.RuleID, Severity: string(f.Severity), Evidence: evidence})
	}
	return out
}

// dkimCoveredReservedHeaders returns the reserved header names that a
// DKIM-Signature header lists in its h= tag. Deleting such a header would
// invalidate the signature.
func (s *session) dkimCoveredReservedHeaders() map[string]bool {
	covered := make(map[string]bool)
	for key := range s.reserved {
		if s.dkimSigned[strings.ToLower(strings.TrimSpace(key))] {
			covered[key] = true
		}
	}
	return covered
}

func (s *session) writeDeleteReservedHeaders(skip map[string]bool) error {
	for key, h := range s.reserved {
		if skip[strings.ToLower(strings.TrimSpace(key))] {
			continue
		}
		// Delete from the last occurrence to the first so per-name indexes
		// keep their meaning on every MTA.
		for idx := h.count; idx >= 1; idx-- {
			payload := make([]byte, 0, 4+len(h.name)+2)
			payload = binary.BigEndian.AppendUint32(payload, uint32(idx))
			payload = append(payload, h.name...)
			payload = append(payload, 0, 0) // NUL-terminated name, empty value
			if err := s.writePacket(respChangeHeader, payload); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *session) writeAddHeader(name, value string) error {
	payload := make([]byte, 0, len(name)+len(value)+2)
	payload = append(payload, name...)
	payload = append(payload, 0)
	payload = append(payload, value...)
	payload = append(payload, 0)
	return s.writePacket(respAddHeader, payload)
}

func (s *session) writeBody(data []byte) {
	if s.bodyFile == nil && s.body.Len()+len(data) <= bodySpillThreshold {
		s.body.Write(data)
		return
	}
	if s.bodyFile == nil {
		f, err := os.CreateTemp("", "mimefence-body-*")
		if err != nil {
			s.server.cfg.Logf("create body spill file: %v", err)
			s.tooLarge = true
			s.body = bytes.Buffer{}
			return
		}
		s.bodyFile = f
		s.bodyFilePath = f.Name()
		if s.body.Len() > 0 {
			if _, err := f.Write(s.body.Bytes()); err != nil {
				s.spillFailed(err)
				return
			}
			s.body = bytes.Buffer{}
		}
	}
	if _, err := s.bodyFile.Write(data); err != nil {
		s.spillFailed(err)
	}
}

func (s *session) spillFailed(err error) {
	s.server.cfg.Logf("write body spill file: %v", err)
	s.tooLarge = true
	s.closeBodyFile()
	s.body = bytes.Buffer{}
}

func (s *session) closeBodyFile() {
	if s.bodyFile == nil {
		return
	}
	name := s.bodyFilePath
	_ = s.bodyFile.Close()
	s.bodyFile = nil
	s.bodyFilePath = ""
	_ = os.Remove(name)
}

func (s *session) rawMessage() ([]byte, error) {
	var b bytes.Buffer
	for _, h := range s.headers {
		b.WriteString(h.name)
		b.WriteString(": ")
		b.WriteString(h.value)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	if s.bodyFile != nil {
		if _, err := s.bodyFile.Seek(0, io.SeekStart); err != nil {
			s.closeBodyFile()
			return nil, fmt.Errorf("read body spill file: %w", err)
		}
		if _, err := io.Copy(&b, s.bodyFile); err != nil {
			s.closeBodyFile()
			return nil, fmt.Errorf("read body spill file: %w", err)
		}
		// The spill file is no longer needed once its contents are in memory.
		s.closeBodyFile()
		return b.Bytes(), nil
	}
	b.Write(s.body.Bytes())
	return b.Bytes(), nil
}

func (s *session) resetMessage() {
	s.headers = nil
	s.reserved = make(map[string]reservedHeader)
	s.reservedTracked = 0
	s.reservedOverflow = false
	s.dkimSigned = make(map[string]bool)
	s.body.Reset()
	s.closeBodyFile()
	s.buffered = 0
	s.tooLarge = false
	s.smokeTest = false
	s.recipients = nil
}

func (s *session) addBytes(n int) bool {
	if s.tooLarge || n > s.server.runtime().maxMessageBytes-s.buffered {
		s.tooLarge = true
		return false
	}
	s.buffered += n
	return true
}

func (s *session) clearMessageMacros() {
	delete(s.macros, "auth_authen")
	delete(s.macros, "auth_type")
	delete(s.macros, "i")
}

func (s *session) handleRcpt(data []byte) {
	// RCPT data is one or more NUL-terminated strings: <addr>\0
	parts := bytes.Split(data, []byte{0})
	for _, p := range parts {
		addr := strings.TrimSpace(string(p))
		if addr == "" {
			continue
		}
		// Strip optional "SMTPUTF8:" or other prefixes? Usually it's like <user@host>
		addr = strings.TrimPrefix(addr, "<")
		addr = strings.TrimSuffix(addr, ">")
		if addr == "" {
			continue
		}
		s.recipients = append(s.recipients, addr)
	}
}

func (s *session) effectiveMode(rt *runtimeConfig) string {
	return s.effectivePolicy(rt).Mode
}

func (s *session) effectivePolicy(rt *runtimeConfig) policy.RecipientResolution {
	return policy.ResolveRecipientPolicy(s.recipients, rt.recipientPolicies, rt.mode, rt.blockMinSeverity, rt.blockRules)
}

// scan runs Scan under a hard deadline. Panics and timeouts become
// unavailable and never stop delivery.
func (s *session) scan(ctx context.Context, raw []byte) verdict.Verdict {
	timeout := s.server.runtime().scanTimeout
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	result := make(chan verdict.Verdict, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				// Log only the panic type: the value may contain message content.
				s.server.cfg.Logf("scan panic (%T)", r)
				result <- verdict.Unavailable()
			}
		}()
		result <- s.server.cfg.Scan(scanCtx, raw)
	}()
	select {
	case v := <-result:
		return normalizeVerdict(v)
	case <-scanCtx.Done():
		s.server.cfg.Logf("scan timeout after %s", timeout)
		return verdict.Unavailable()
	}
}

func normalizeVerdict(v verdict.Verdict) verdict.Verdict {
	switch v.Status {
	case verdict.StatusClean, verdict.StatusSuspicious, verdict.StatusUnavailable:
		return v
	default:
		return verdict.Unavailable()
	}
}
