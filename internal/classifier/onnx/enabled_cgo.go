//go:build onnx && cgo

package onnx

/*
#cgo LDFLAGS: -lonnxruntime
#include <onnxruntime_c_api.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct mf_session {
  const OrtApi* api;
  OrtEnv* env;
  OrtSessionOptions* options;
  OrtSession* session;
  OrtMemoryInfo* mem_info;
} mf_session;

static const char* mf_version(void) {
  const OrtApiBase* base = OrtGetApiBase();
  return base ? base->GetVersionString() : NULL;
}

static char* mf_strdup(const char* s) {
  if (!s) s = "unknown error";
  size_t n = strlen(s) + 1;
  char* out = (char*)malloc(n);
  if (out) memcpy(out, s, n);
  return out;
}

static char* mf_take_status(const OrtApi* api, OrtStatus* status) {
  if (!status) return NULL;
  const char* msg = api->GetErrorMessage(status);
  char* out = mf_strdup(msg ? msg : "unknown ONNX Runtime error");
  api->ReleaseStatus(status);
  return out;
}

static char* mf_new_run_options(mf_session* s, OrtRunOptions** out) {
  return mf_take_status(s->api, s->api->CreateRunOptions(out));
}

static void mf_terminate_run(mf_session* s, OrtRunOptions* options) {
  OrtStatus* st = s->api->RunOptionsSetTerminate(options);
  if (st) s->api->ReleaseStatus(st);
}

static void mf_release_run_options(mf_session* s, OrtRunOptions* options) {
  if (options) s->api->ReleaseRunOptions(options);
}

static mf_session* mf_session_free(mf_session* s) {
  if (!s) return NULL;
  if (s->api) {
    if (s->mem_info) s->api->ReleaseMemoryInfo(s->mem_info);
    if (s->session) s->api->ReleaseSession(s->session);
    if (s->options) s->api->ReleaseSessionOptions(s->options);
    if (s->env) s->api->ReleaseEnv(s->env);
  }
  free(s);
  return NULL;
}

static mf_session* mf_open(const char* model_path, int threads, char** out_err) {
  *out_err = NULL;
  const OrtApiBase* base = OrtGetApiBase();
  const OrtApi* api = base ? base->GetApi(ORT_API_VERSION) : NULL;
  if (!api) {
    *out_err = mf_strdup("ONNX Runtime API version mismatch");
    return NULL;
  }
  mf_session* s = (mf_session*)calloc(1, sizeof(mf_session));
  if (!s) {
    *out_err = mf_strdup("out of memory");
    return NULL;
  }
  s->api = api;

  OrtStatus* st = api->CreateEnv(ORT_LOGGING_LEVEL_WARNING, "mimefence", &s->env);
  *out_err = mf_take_status(api, st);
  if (*out_err) return mf_session_free(s);

  st = api->CreateSessionOptions(&s->options);
  *out_err = mf_take_status(api, st);
  if (*out_err) return mf_session_free(s);

  if (threads > 0) {
    st = api->SetIntraOpNumThreads(s->options, threads);
    *out_err = mf_take_status(api, st);
    if (*out_err) return mf_session_free(s);
  }
  st = api->SetSessionGraphOptimizationLevel(s->options, ORT_ENABLE_ALL);
  *out_err = mf_take_status(api, st);
  if (*out_err) return mf_session_free(s);
  // Disable the memory pattern so concurrent runs reuse a smaller CPU arena.
  st = api->DisableMemPattern(s->options);
  *out_err = mf_take_status(api, st);
  if (*out_err) return mf_session_free(s);

  st = api->CreateSession(s->env, model_path, s->options, &s->session);
  *out_err = mf_take_status(api, st);
  if (*out_err) return mf_session_free(s);

  st = api->CreateCpuMemoryInfo(OrtArenaAllocator, OrtMemTypeDefault, &s->mem_info);
  *out_err = mf_take_status(api, st);
  if (*out_err) return mf_session_free(s);

  return s;
}

static void mf_close(mf_session* s) {
  mf_session_free(s);
}

// mf_mem_pattern_enabled returns 1 when the session memory pattern is enabled,
// 0 when it is disabled, and -1 when the runtime cannot report it.
static int mf_mem_pattern_enabled(mf_session* s) {
  int out = -1;
  OrtStatus* st = s->api->GetMemPatternEnabled(s->options, &out);
  if (st) {
    s->api->ReleaseStatus(st);
    return -1;
  }
  return out;
}

static char* mf_read_scores(mf_session* s, OrtValue* output, float out_scores[2]) {
  OrtTensorTypeAndShapeInfo* info = NULL;
  OrtStatus* st = s->api->GetTensorTypeAndShape(output, &info);
  char* err = mf_take_status(s->api, st);
  if (err) return err;
  if (!info) return mf_strdup("ONNX output has no type info");

  enum ONNXTensorElementDataType elem_type;
  st = s->api->GetTensorElementType(info, &elem_type);
  err = mf_take_status(s->api, st);
  if (err) {
    s->api->ReleaseTensorTypeAndShapeInfo(info);
    return err;
  }

  size_t dims_count = 0;
  st = s->api->GetDimensionsCount(info, &dims_count);
  err = mf_take_status(s->api, st);
  if (err) {
    s->api->ReleaseTensorTypeAndShapeInfo(info);
    return err;
  }
  int64_t count = 1;
  if (dims_count > 0) {
    int64_t* dims = (int64_t*)malloc(sizeof(int64_t) * dims_count);
    if (!dims) {
      s->api->ReleaseTensorTypeAndShapeInfo(info);
      return mf_strdup("out of memory");
    }
    st = s->api->GetDimensions(info, dims, dims_count);
    err = mf_take_status(s->api, st);
    if (!err) {
      for (size_t i = 0; i < dims_count; i++) count *= dims[i];
    }
    free(dims);
  }
  s->api->ReleaseTensorTypeAndShapeInfo(info);
  if (err) return err;
  if (count < 2) {
    return mf_strdup("ONNX output must contain attack and harmful scores");
  }

  void* data = NULL;
  st = s->api->GetTensorMutableData(output, &data);
  err = mf_take_status(s->api, st);
  if (err) return err;
  if (!data) return mf_strdup("ONNX output has no data");

  if (elem_type == ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT) {
    out_scores[0] = ((float*)data)[0];
    out_scores[1] = ((float*)data)[1];
  } else if (elem_type == ONNX_TENSOR_ELEMENT_DATA_TYPE_DOUBLE) {
    out_scores[0] = (float)((double*)data)[0];
    out_scores[1] = (float)((double*)data)[1];
  } else {
    return mf_strdup("ONNX output must be float or double");
  }
  return NULL;
}

static char* mf_run(mf_session* s, const OrtValue* const* inputs, OrtRunOptions* run_options,
                    float out_scores[2]) {
  const char* input_names[2] = {"input_ids", "attention_mask"};
  const char* output_name = "logits";
  OrtValue* output = NULL;
  OrtStatus* st = s->api->Run(s->session, run_options, input_names, inputs, 2,
                              &output_name, 1, &output);
  char* err = mf_take_status(s->api, st);
  if (err) return err;
  err = mf_read_scores(s, output, out_scores);
  if (output) s->api->ReleaseValue(output);
  return err;
}

static char* mf_score_tokens(mf_session* s, const int64_t* ids, const int64_t* mask,
                             size_t n, OrtRunOptions* run_options, float out_scores[2]) {
  if (n == 0) return mf_strdup("no tokens");
  int64_t shape[2] = {1, (int64_t)n};
  size_t bytes = n * sizeof(int64_t);
  OrtValue* ids_val = NULL;
  OrtValue* mask_val = NULL;
  OrtStatus* st = s->api->CreateTensorWithDataAsOrtValue(
      s->mem_info, (void*)ids, bytes, shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &ids_val);
  char* err = mf_take_status(s->api, st);
  if (err) return err;
  st = s->api->CreateTensorWithDataAsOrtValue(
      s->mem_info, (void*)mask, bytes, shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &mask_val);
  err = mf_take_status(s->api, st);
  if (!err) {
    const OrtValue* inputs[2] = {ids_val, mask_val};
    err = mf_run(s, inputs, run_options, out_scores);
  }
  if (ids_val) s->api->ReleaseValue(ids_val);
  if (mask_val) s->api->ReleaseValue(mask_val);
  return err;
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/TouchFlows/mimefence/internal/classifier"
)

// stuckGrace is how long a native run may stay active after termination was
// requested before the scorer is marked stuck.
const stuckGrace = 100 * time.Millisecond

var errRunStuck = errors.New("ONNX run is stuck after termination request; refusing new scores")

type scorer struct {
	mu        sync.Mutex
	session   *C.mf_session
	tokenizer *Tokenizer
	active    int
	closed    bool
	stuck     bool
}

func open(cfg Config) (classifier.Scorer, error) {
	if strings.TrimSpace(cfg.ModelPath) == "" {
		return nil, fmt.Errorf("%w: ONNX model path is empty", classifier.ErrUnavailable)
	}
	if strings.TrimSpace(cfg.TokenizerPath) == "" {
		return nil, fmt.Errorf("%w: ONNX tokenizer path is empty", classifier.ErrUnavailable)
	}
	if _, err := os.Stat(cfg.ModelPath); err != nil {
		return nil, fmt.Errorf("%w: model: %v", classifier.ErrUnavailable, err)
	}
	maxTokens := cfg.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 512
	}
	tok, err := LoadTokenizer(cfg.TokenizerPath, maxTokens)
	if err != nil {
		return nil, fmt.Errorf("%w: tokenizer: %v", classifier.ErrUnavailable, err)
	}
	modelPath := C.CString(cfg.ModelPath)
	defer C.free(unsafe.Pointer(modelPath))
	var cErr *C.char
	session := C.mf_open(modelPath, C.int(cfg.Threads), &cErr)
	if cErr != nil {
		defer C.free(unsafe.Pointer(cErr))
		return nil, fmt.Errorf("%w: %s", classifier.ErrUnavailable, C.GoString(cErr))
	}
	if session == nil {
		return nil, fmt.Errorf("%w: ONNX Runtime returned no session", classifier.ErrUnavailable)
	}
	return &scorer{session: session, tokenizer: tok}, nil
}

func (s *scorer) Name() string { return "onnx" }

// memPatternEnabled reports the session memory pattern setting.
func (s *scorer) memPatternEnabled() int {
	return int(C.mf_mem_pattern_enabled(s.session))
}

// RuntimeVersion returns the linked ONNX Runtime version string.
func RuntimeVersion() string {
	if v := C.mf_version(); v != nil {
		return C.GoString(v)
	}
	return "unknown"
}

// Close releases the ONNX Runtime session. It is safe to call more than once.
// Close does not wait for an active Score call. If a native run does not return
// after termination is requested, the run keeps its session until it returns,
// but Close returns and shutdown does not hang.
func (s *scorer) Close() error {
	s.mu.Lock()
	s.closed = true
	s.releaseSessionLocked()
	s.mu.Unlock()
	return nil
}

func (s *scorer) release() {
	s.mu.Lock()
	s.active--
	if s.active == 0 {
		// The stuck run returned, so the session is usable again.
		s.stuck = false
	}
	s.releaseSessionLocked()
	s.mu.Unlock()
}

func (s *scorer) releaseSessionLocked() {
	if s.closed && s.active == 0 && s.session != nil {
		C.mf_close(s.session)
		s.session = nil
	}
}

func (s *scorer) markStuck() {
	s.mu.Lock()
	if s.active > 0 {
		s.stuck = true
	}
	s.mu.Unlock()
}

// Score tokenizes one chunk and runs the model. ONNX Runtime Run is synchronous;
// a watchdog sets the run's terminate flag when the context ends.
func (s *scorer) Score(ctx context.Context, chunk classifier.Chunk) (classifier.Scores, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ids, err := s.tokenizer.Encode(chunk.Text)
	if err != nil {
		return nil, fmt.Errorf("tokenize: %w", err)
	}
	if len(ids) == 0 {
		return nil, errors.New("tokenizer returned no tokens")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	mask := make([]int64, len(ids))
	for i := range mask {
		mask[i] = 1
	}

	s.mu.Lock()
	if s.closed || s.session == nil {
		s.mu.Unlock()
		return nil, errors.New("ONNX session is closed")
	}
	if s.stuck {
		s.mu.Unlock()
		return nil, errRunStuck
	}
	s.active++
	session := s.session
	s.mu.Unlock()
	defer s.release()

	var runOptions *C.OrtRunOptions
	if cErr := C.mf_new_run_options(session, &runOptions); cErr != nil {
		defer C.free(unsafe.Pointer(cErr))
		return nil, errors.New(C.GoString(cErr))
	}
	defer C.mf_release_run_options(session, runOptions)

	terminated := make(chan struct{})
	var graceTimer *time.Timer
	stopCancel := context.AfterFunc(ctx, func() {
		C.mf_terminate_run(session, runOptions)
		graceTimer = time.AfterFunc(stuckGrace, s.markStuck)
		close(terminated)
	})
	var scores [2]C.float
	cErr := C.mf_score_tokens(session,
		(*C.int64_t)(unsafe.Pointer(&ids[0])), (*C.int64_t)(unsafe.Pointer(&mask[0])),
		C.size_t(len(ids)), runOptions, &scores[0])
	if !stopCancel() {
		<-terminated
	}
	if graceTimer != nil {
		graceTimer.Stop()
	}
	if cErr != nil {
		defer C.free(unsafe.Pointer(cErr))
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, errors.New(C.GoString(cErr))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return classifier.Scores{
		classifier.OutputAttack:  float64(scores[0]),
		classifier.OutputHarmful: float64(scores[1]),
	}, nil
}
