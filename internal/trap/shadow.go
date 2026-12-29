package trap

import (
	"context"
	"sync"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
	"github.com/TouchFlows/mimefence/internal/message"
	"github.com/TouchFlows/mimefence/internal/telemetry"
	"github.com/TouchFlows/mimefence/internal/verdict"
)

// ShadowConfig controls the bounded in-memory shadow worker.
type ShadowConfig struct {
	Options   Options
	Timeout   time.Duration
	Workers   int
	QueueSize int
	Metrics   *Metrics
	AuditLog  func(telemetry.AuditEvent)
}

// Shadow runs sealed-context probes after the Milter response was sent. It
// only writes audit records and can never change a verdict or header.
type Shadow struct {
	cfg    ShadowConfig
	ctx    context.Context
	cancel context.CancelFunc
	jobs   chan shadowJob
	wg     sync.WaitGroup
	once   sync.Once
	mu     sync.Mutex
	closed bool
}

// originClassifier is the classifier generation that produced the base
// scores. A job holds one reference until its probes finish, so a SIGHUP
// reload cannot close the old classifier or swap in the new one mid-job.
type originClassifier interface {
	classifier.Classifier
	Model() string
	Acquire() bool
	Release()
}

type shadowJob struct {
	queueID    string
	raw        []byte
	baseScores map[string]float64
	classifier classifier.Classifier
	backend    string
	model      string
	release    func()
}

func (j *shadowJob) releaseRef() {
	if j.release != nil {
		j.release()
		j.release = nil
	}
}

const (
	defaultShadowTimeout   = 3 * time.Second
	defaultShadowWorkers   = 1
	defaultShadowQueueSize = 32
)

// NewShadow starts the bounded workers.
func NewShadow(cfg ShadowConfig) *Shadow {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultShadowTimeout
	}
	if cfg.Workers <= 0 {
		cfg.Workers = defaultShadowWorkers
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = defaultShadowQueueSize
	}
	if cfg.AuditLog == nil {
		cfg.AuditLog = func(telemetry.AuditEvent) {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Shadow{
		cfg:    cfg,
		ctx:    ctx,
		cancel: cancel,
		jobs:   make(chan shadowJob, cfg.QueueSize),
	}
	for i := 0; i < cfg.Workers; i++ {
		s.wg.Add(1)
		go s.worker()
	}
	return s
}

// Enqueue copies an eligible message into the bounded queue. It is safe to
// call after the Milter has already sent its response. A full queue drops the
// job and records queue_full without copying the raw message.
func (s *Shadow) Enqueue(queueID string, raw []byte, base verdict.Verdict) {
	if s == nil {
		return
	}
	if _, ok := InBand(base, s.cfg.Options); !ok {
		return
	}
	origin, ok := base.Classifier.Origin.(originClassifier)
	if !ok || !origin.Acquire() {
		// Missing, unknown or retired classifier generation: drop the job
		// rather than compare base scores with probes from another generation.
		return
	}
	backend := origin.Name()
	model := origin.Model()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		origin.Release()
		return
	}
	if len(s.jobs) >= cap(s.jobs) {
		s.mu.Unlock()
		origin.Release()
		s.cfg.Metrics.Record(Result{Status: StatusQueueFull}, 0)
		s.log(telemetry.AuditTrap{
			Mode:    ModeShadow,
			Status:  StatusQueueFull,
			Backend: backend,
			Model:   model,
		}, queueID)
		return
	}
	scores := make(map[string]float64, len(base.Classifier.Scores))
	for name, score := range base.Classifier.Scores {
		scores[name] = score
	}
	job := shadowJob{
		queueID:    queueID,
		raw:        append([]byte(nil), raw...),
		baseScores: scores,
		classifier: origin,
		backend:    backend,
		model:      model,
		release:    origin.Release,
	}
	// All sends hold s.mu and workers only receive, so the queue cannot fill
	// between the check and this send.
	s.jobs <- job
	s.mu.Unlock()
}

func (s *Shadow) worker() {
	defer s.wg.Done()
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}
		select {
		case <-s.ctx.Done():
			return
		case job := <-s.jobs:
			if s.ctx.Err() != nil {
				job.releaseRef()
				return
			}
			s.process(job)
		}
	}
}

func (s *Shadow) process(job shadowJob) {
	defer job.releaseRef()
	start := time.Now()
	result := s.evaluate(job)
	elapsed := time.Since(start)
	s.cfg.Metrics.Record(result, elapsed)
	s.log(telemetry.AuditTrap{
		Mode:          ModeShadow,
		Status:        result.Status,
		Backend:       job.backend,
		Model:         job.model,
		Score:         result.Score,
		Signals:       result.Signals,
		WouldSeverity: string(result.WouldSeverity),
		WouldFlag:     result.WouldFlag,
		LatencyMs:     elapsed.Milliseconds(),
	}, job.queueID)
}

func (s *Shadow) evaluate(job shadowJob) (result Result) {
	defer func() {
		if recover() != nil {
			result = Result{Status: StatusError}
		}
	}()
	msg, err := message.Parse(job.raw)
	if err != nil {
		return Result{Status: StatusError}
	}
	input := message.Extract(msg).ClassifierInput
	if input == "" {
		return Result{Status: StatusSkipped}
	}
	if job.classifier == nil {
		return Result{Status: StatusError}
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.cfg.Timeout)
	defer cancel()
	result, err = Evaluate(ctx, job.classifier, input, job.baseScores, s.cfg.Options)
	if err != nil {
		return Result{Status: StatusForError(err)}
	}
	return result
}

func (s *Shadow) log(tr telemetry.AuditTrap, queueID string) {
	s.cfg.AuditLog(telemetry.AuditEvent{
		Event:   "trap",
		QueueID: queueID,
		Trap:    &tr,
	})
}

// Close stops the workers, cancels in-flight classifier probes and drops
// queued jobs. Every acquired classifier reference is released. It is safe to
// call more than once.
func (s *Shadow) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.cancel()
		s.mu.Unlock()
		s.wg.Wait()
		for {
			select {
			case job := <-s.jobs:
				job.releaseRef()
			default:
				return
			}
		}
	})
}
