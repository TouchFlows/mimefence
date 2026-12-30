package main

import (
	"errors"
	"sync"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/config"
	"github.com/TouchFlows/mimefence/internal/telemetry"
	"github.com/TouchFlows/mimefence/internal/trap"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

// newTrapShadow builds the configured shadow worker. A nil worker means the
// trap is off. The worker reuses the same Fortress-XS classifier as the normal
// scan and has no other provider, endpoint or model.
func trapOptionsFromConfig(cfg config.Config, thresholds map[string]float64) trap.Options {
	return trap.Options{
		Band:          cfg.Trap.Band,
		Weights:       cfg.Trap.Weights,
		FlagAt:        cfg.Trap.FlagAt,
		HighAt:        cfg.Trap.HighAt,
		MaxInputRunes: cfg.Trap.MaxInputChars,
		Thresholds:    thresholds,
	}
}

func trapTimeoutFromConfig(cfg config.Config) (time.Duration, error) {
	timeout, err := time.ParseDuration(cfg.Trap.Timeout)
	if err != nil {
		return 0, err
	}
	if timeout <= 0 {
		return 0, errors.New("trap timeout must be > 0")
	}
	return timeout, nil
}

func newTrapShadow(cfg config.Config, cl classifier.Classifier, thresholds map[string]float64, metrics *trap.Metrics, auditLog func(telemetry.AuditEvent)) (*trap.Shadow, error) {
	if cfg.Trap.Mode == "" || cfg.Trap.Mode == trap.ModeOff {
		return nil, nil
	}
	if cfg.Trap.Mode != trap.ModeShadow {
		return nil, errors.New("trap mode must be off or shadow in this build")
	}
	if cl == nil {
		return nil, errors.New("trap shadow requires the Fortress-XS classifier (classifier backend onnx)")
	}
	timeout, err := trapTimeoutFromConfig(cfg)
	if err != nil {
		return nil, err
	}
	opts := trapOptionsFromConfig(cfg, thresholds)
	return trap.NewShadow(trap.ShadowConfig{
		Options:   opts,
		Timeout:   timeout,
		Workers:   cfg.Trap.Workers,
		QueueSize: cfg.Trap.QueueSize,
		Metrics:   metrics,
		AuditLog:  auditLog,
	}), nil
}

// reloadableShadow holds the active shadow worker. The Milter hook holds this
// wrapper, so SIGHUP can replace the worker without changing the socket.
type reloadableShadow struct {
	mu     sync.Mutex
	shadow *trap.Shadow
}

// Enqueue forwards an eligible message. It is safe when no worker is active.
func (r *reloadableShadow) Enqueue(queueID string, raw []byte, v verdict.Verdict) {
	if r == nil {
		return
	}
	r.mu.Lock()
	s := r.shadow
	r.mu.Unlock()
	if s != nil {
		s.Enqueue(queueID, raw, v)
	}
}

// Replace swaps in next and closes the old worker. A nil next disables the
// trap. The old worker is closed after the swap so new messages use next.
func (r *reloadableShadow) Replace(next *trap.Shadow) error {
	r.mu.Lock()
	old := r.shadow
	r.shadow = next
	r.mu.Unlock()
	if old != nil {
		old.Close()
	}
	return nil
}

// Close stops the active worker.
func (r *reloadableShadow) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	old := r.shadow
	r.shadow = nil
	r.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

// reloadTrapShadow builds a worker from cfg and swaps it in. A build error
// leaves the active worker unchanged.
func reloadTrapShadow(r *reloadableShadow, cfg config.Config, cl classifier.Classifier, thresholds map[string]float64, metrics *trap.Metrics, auditLog func(telemetry.AuditEvent)) (swapped bool, err error) {
	next, err := newTrapShadow(cfg, cl, thresholds, metrics, auditLog)
	if err != nil {
		return false, err
	}
	if err := r.Replace(next); err != nil {
		return true, err
	}
	return true, nil
}
