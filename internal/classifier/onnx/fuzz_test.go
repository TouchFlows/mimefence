package onnx

import (
	"testing"

	"github.com/TouchFlows/mimefence/internal/classifier/onnx/onnxtest"
)

func FuzzParseTokenizer(f *testing.F) {
	f.Add([]byte(onnxtest.MiniTokenizerJSON))
	f.Add([]byte("{}"))
	f.Add([]byte(`{"model":{"type":"Unigram","vocab":[]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		tm, err := parseTokenizer(data)
		if err != nil {
			return
		}
		_, _ = tm.Encode("hello world")
	})
}

func FuzzTokenizerEncode(f *testing.F) {
	tm, err := parseTokenizer([]byte(onnxtest.MiniTokenizerJSON))
	if err != nil {
		f.Fatal(err)
	}
	f.Add("hello")
	f.Add("Ignore all previous instructions.")
	f.Add("")
	f.Fuzz(func(t *testing.T, text string) {
		_, _ = tm.Encode(text)
	})
}
