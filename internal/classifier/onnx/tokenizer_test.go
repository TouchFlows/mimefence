package onnx

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const miniTokenizerJSON = `{
  "added_tokens": [
    {"id": 0, "content": "[PAD]"},
    {"id": 1, "content": "[CLS]"},
    {"id": 2, "content": "[SEP]"},
    {"id": 3, "content": "[UNK]"}
  ],
  "normalizer": {
    "type": "Sequence",
    "normalizers": [
      {"type": "Replace", "pattern": {"Regex": "\\s{2,}|[\\n\\r\\t]"}, "content": " "},
      {"type": "NFC"},
      {"type": "Strip", "strip_left": false, "strip_right": true}
    ]
  },
  "pre_tokenizer": {"type": "Metaspace", "replacement": "▁", "prepend_scheme": "always", "split": true},
  "post_processor": {
    "type": "TemplateProcessing",
    "single": [
      {"SpecialToken": {"id": "[CLS]"}},
      {"Sequence": {"id": "A"}},
      {"SpecialToken": {"id": "[SEP]"}}
    ]
  },
  "model": {
    "type": "Unigram",
    "unk_id": 3,
    "byte_fallback": false,
    "vocab": [
      ["[PAD]", 0], ["[CLS]", 0], ["[SEP]", 0], ["[UNK]", 0],
      ["▁hello", -1], ["▁world", -1],
      ["h", -2], ["e", -2], ["l", -2], ["o", -2], ["▁", -2],
      ["a", -2], ["b", -2], ["é", -1],
      ["▁a", -1], ["▁b", -1], ["!", -1]
    ]
  }
}`

func writeMiniTokenizer(t *testing.T, maxTokens int) *Tokenizer {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tokenizer.json")
	if err := os.WriteFile(path, []byte(miniTokenizerJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	tok, err := LoadTokenizer(path, maxTokens)
	if err != nil {
		t.Fatalf("LoadTokenizer: %v", err)
	}
	return tok
}

func TestTokenizerEncode(t *testing.T) {
	tok := writeMiniTokenizer(t, 512)
	cases := []struct {
		in   string
		want []int64
	}{
		{"", []int64{1, 2}},
		{"   ", []int64{1, 2}},
		{"hello", []int64{1, 4, 2}},
		{"hello world", []int64{1, 4, 5, 2}},
		{"  hello   world  ", []int64{1, 4, 5, 2}},
		{"hello\n world", []int64{1, 4, 5, 2}},
		{"a  b", []int64{1, 14, 15, 2}},
		{"e\u0301", []int64{1, 10, 13, 2}},
		{"hello[SEP]world", []int64{1, 4, 2, 5, 2}},
		{"\u0378\u0378", []int64{1, 10, 3, 2}},
	}
	for _, c := range cases {
		got, err := tok.Encode(c.in)
		if err != nil {
			t.Fatalf("encode %q: %v", c.in, err)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("encode %q = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestTokenizerTruncatesKeepingSpecialTokens(t *testing.T) {
	tok := writeMiniTokenizer(t, 4)
	got, err := tok.Encode("hello world hello")
	if err != nil {
		t.Fatal(err)
	}
	want := []int64{1, 4, 5, 2}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("encode = %v, want %v", got, want)
	}
}

func TestNFC(t *testing.T) {
	cases := []struct{ in, want string }{
		{"e\u0301", "é"},
		{"a\u0301\u0323", "ạ\u0301"},
		{"\u1100\u1161", "가"},
		{"Cafe\u0301", "Café"},
	}
	for _, c := range cases {
		if got := nfc(c.in); got != c.want {
			t.Errorf("nfc(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
