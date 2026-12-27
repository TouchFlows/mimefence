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

static char* mf_read_score(mf_session* s, OrtValue* output, int output_index, float* out_score) {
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
  if (output_index < 0 || (int64_t)output_index >= count) {
    return mf_strdup("ONNX output index out of range");
  }

  void* data = NULL;
  st = s->api->GetTensorMutableData(output, &data);
  err = mf_take_status(s->api, st);
  if (err) return err;
  if (!data) return mf_strdup("ONNX output has no data");

  if (elem_type == ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT) {
    *out_score = ((float*)data)[output_index];
  } else if (elem_type == ONNX_TENSOR_ELEMENT_DATA_TYPE_DOUBLE) {
    *out_score = (float)((double*)data)[output_index];
  } else {
    return mf_strdup("ONNX output must be float or double");
  }
  return NULL;
}

static char* mf_run_one(mf_session* s, const char* output_name, int output_index,
                        const char* const* input_names, const OrtValue* const* inputs,
                        size_t input_count, float* out_score) {
  OrtValue* output = NULL;
  OrtStatus* st = s->api->Run(s->session, NULL, input_names, inputs, input_count,
                              &output_name, 1, &output);
  char* err = mf_take_status(s->api, st);
  if (err) return err;
  err = mf_read_score(s, output, output_index, out_score);
  if (output) s->api->ReleaseValue(output);
  return err;
}

static char* mf_score_tokens(mf_session* s, int output_index,
                             const int64_t* ids, const int64_t* mask, size_t n,
                             float* out_score) {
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
    const char* names[2] = {"input_ids", "attention_mask"};
    const OrtValue* inputs[2] = {ids_val, mask_val};
    const char* output_name = "logits";
    err = mf_run_one(s, output_name, output_index, names, inputs, 2, out_score);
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
	"unsafe"

	"github.com/TouchFlows/mimefence/internal/classifier"
)

type scorer struct {
	mu          sync.RWMutex
	session     *C.mf_session
	tokenizer   *Tokenizer
	outputIndex int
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
	return &scorer{
		session:     session,
		tokenizer:   tok,
		outputIndex: cfg.OutputIndex,
	}, nil
}

func (s *scorer) Name() string { return "onnx" }

// Close releases the ONNX Runtime session. It is safe to call more than once.
func (s *scorer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.session != nil {
		C.mf_close(s.session)
		s.session = nil
	}
	return nil
}

// Score tokenizes one chunk and runs the model. ONNX Runtime Run is synchronous,
// so context cancellation is checked before and after the model call.
func (s *scorer) Score(ctx context.Context, chunk classifier.Chunk) (float64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	ids, err := s.tokenizer.Encode(chunk.Text)
	if err != nil {
		return 0, fmt.Errorf("tokenize: %w", err)
	}
	if len(ids) == 0 {
		return 0, errors.New("tokenizer returned no tokens")
	}
	mask := make([]int64, len(ids))
	for i := range mask {
		mask[i] = 1
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.session == nil {
		return 0, errors.New("ONNX session is closed")
	}
	var score C.float
	cErr := C.mf_score_tokens(s.session, C.int(s.outputIndex),
		(*C.int64_t)(unsafe.Pointer(&ids[0])), (*C.int64_t)(unsafe.Pointer(&mask[0])),
		C.size_t(len(ids)), &score)
	if cErr != nil {
		defer C.free(unsafe.Pointer(cErr))
		return 0, errors.New(C.GoString(cErr))
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return float64(score), nil
}
