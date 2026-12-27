// Package onnxtest builds small ONNX models and tokenizers for tests.
package onnxtest

import (
	"encoding/binary"
	"fmt"
	"math"
)

const MiniTokenizerJSON = `{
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

func pbRawVarint(value uint64) []byte {
	var out []byte
	for value >= 0x80 {
		out = append(out, byte(value)|0x80)
		value >>= 7
	}
	return append(out, byte(value))
}

func pbKey(field, wire int) []byte {
	return pbRawVarint(uint64(field)<<3 | uint64(wire))
}

func pbVarint(field int, value uint64) []byte {
	return append(pbKey(field, 0), pbRawVarint(value)...)
}

func pbBytes(field int, data []byte) []byte {
	out := pbKey(field, 2)
	out = append(out, pbRawVarint(uint64(len(data)))...)
	return append(out, data...)
}

func pbString(field int, value string) []byte {
	return pbBytes(field, []byte(value))
}

func pbTensor(name string, dims []int64, dataType int, raw []byte) []byte {
	var out []byte
	for _, dim := range dims {
		out = append(out, pbVarint(1, uint64(dim))...)
	}
	out = append(out, pbVarint(2, uint64(dataType))...)
	if name != "" {
		out = append(out, pbString(8, name)...)
	}
	return append(out, pbBytes(9, raw)...)
}

func pbValueInfo(name string, elemType int, dims ...int64) []byte {
	var shape []byte
	for _, dim := range dims {
		shape = append(shape, pbBytes(1, pbVarint(1, uint64(dim)))...)
	}
	var tensorType []byte
	tensorType = append(tensorType, pbVarint(1, uint64(elemType))...)
	tensorType = append(tensorType, pbBytes(2, shape)...)
	var typ []byte
	typ = append(typ, pbBytes(1, tensorType)...)
	var out []byte
	out = append(out, pbString(1, name)...)
	return append(out, pbBytes(2, typ)...)
}

func pbIntAttr(name string, value int64) []byte {
	var out []byte
	out = append(out, pbString(1, name)...)
	out = append(out, pbVarint(3, uint64(value))...)
	return append(out, pbVarint(20, 2)...)
}

func pbTensorAttr(name string, tensor []byte) []byte {
	var out []byte
	out = append(out, pbString(1, name)...)
	out = append(out, pbBytes(5, tensor)...)
	return append(out, pbVarint(20, 4)...)
}

func pbNode(op string, inputs, outputs []string, attrs ...[]byte) []byte {
	var out []byte
	for _, input := range inputs {
		out = append(out, pbString(1, input)...)
	}
	for _, output := range outputs {
		out = append(out, pbString(2, output)...)
	}
	out = append(out, pbString(4, op)...)
	for _, attr := range attrs {
		out = append(out, pbBytes(5, attr)...)
	}
	return out
}

func wrapModel(graph []byte) []byte {
	var opset []byte
	opset = append(opset, pbVarint(2, 13)...)
	var model []byte
	model = append(model, pbVarint(1, 8)...)
	model = append(model, pbString(2, "mimefence-test")...)
	model = append(model, pbBytes(7, graph)...)
	model = append(model, pbBytes(8, opset)...)
	return model
}

func floatTensor(name string, dims []int64, values ...float32) []byte {
	raw := make([]byte, len(values)*4)
	for i, value := range values {
		binary.LittleEndian.PutUint32(raw[i*4:], math.Float32bits(value))
	}
	return pbTensor(name, dims, 1, raw)
}

func int64Tensor(name string, dims []int64, values ...int64) []byte {
	raw := make([]byte, len(values)*8)
	for i, value := range values {
		binary.LittleEndian.PutUint64(raw[i*8:], uint64(value))
	}
	return pbTensor(name, dims, 7, raw)
}

// SlowModel returns a Fortress-shaped model with many MatMul nodes. A context
// timeout stops it between nodes, but it runs long enough to trigger one.
func SlowModel() []byte {
	const size = 512
	const matmuls = 500

	weight := make([]byte, size*size*4)
	bits := math.Float32bits(1.0 / size)
	for i := 0; i < size*size; i++ {
		binary.LittleEndian.PutUint32(weight[i*4:], bits)
	}
	proj := make([]byte, 2*size*4)
	for i := 0; i < 2*size; i++ {
		binary.LittleEndian.PutUint32(proj[i*4:], bits)
	}
	shape := make([]byte, 16)
	binary.LittleEndian.PutUint64(shape[0:8], size)
	binary.LittleEndian.PutUint64(shape[8:16], size)

	var nodes []byte
	add := func(node []byte) { nodes = append(nodes, pbBytes(1, node)...) }
	add(pbNode("Cast", []string{"input_ids"}, []string{"ids_f"}, pbIntAttr("to", 1)))
	add(pbNode("Cast", []string{"attention_mask"}, []string{"mask_f"}, pbIntAttr("to", 1)))
	add(pbNode("Add", []string{"ids_f", "mask_f"}, []string{"x"}))
	add(pbNode("MatMul", []string{"x", "proj"}, []string{"y"}))
	add(pbNode("Expand", []string{"y", "shape"}, []string{"z"}))
	prev := "z"
	for i := 0; i < matmuls; i++ {
		next := "logits"
		if i < matmuls-1 {
			next = fmt.Sprintf("m%d", i)
		}
		add(pbNode("MatMul", []string{prev, "weight"}, []string{next}))
		prev = next
	}

	var graph []byte
	graph = append(graph, nodes...)
	graph = append(graph, pbString(2, "slow")...)
	graph = append(graph, pbBytes(5, pbTensor("weight", []int64{size, size}, 1, weight))...)
	graph = append(graph, pbBytes(5, pbTensor("proj", []int64{2, size}, 1, proj))...)
	graph = append(graph, pbBytes(5, pbTensor("shape", []int64{2}, 7, shape))...)
	graph = append(graph, pbBytes(11, pbValueInfo("input_ids", 7, 1, 2))...)
	graph = append(graph, pbBytes(11, pbValueInfo("attention_mask", 7, 1, 2))...)
	graph = append(graph, pbBytes(12, pbValueInfo("logits", 1, size, size))...)
	return wrapModel(graph)
}

// StuckModel returns a small model with one MatMul kernel of the given size.
// ONNX Runtime only checks the terminate flag between nodes, so the kernel
// keeps running after termination is requested.
func StuckModel(size int) []byte {
	// The empty chunk tokenizes to ids [1,2] and mask [1,1], whose values sum
	// to 5. Adding size-5 gives the dynamic shape [size,size], so the model
	// file stays small.
	var nodes []byte
	add := func(node []byte) { nodes = append(nodes, pbBytes(1, node)...) }
	add(pbNode("Add", []string{"input_ids", "attention_mask"}, []string{"summed"}))
	add(pbNode("ReduceSum", []string{"summed", "axes"}, []string{"total"}, pbIntAttr("keepdims", 0)))
	add(pbNode("Add", []string{"total", "offset"}, []string{"dim"}))
	add(pbNode("Expand", []string{"dim", "expand_shape"}, []string{"dims"}))
	add(pbNode("ConstantOfShape", []string{"dims"}, []string{"matrix"},
		pbTensorAttr("value", floatTensor("", []int64{1}, 0.25))))
	add(pbNode("MatMul", []string{"matrix", "matrix"}, []string{"logits"}))

	var graph []byte
	graph = append(graph, nodes...)
	graph = append(graph, pbString(2, "stuck")...)
	graph = append(graph, pbBytes(5, int64Tensor("axes", []int64{2}, 0, 1))...)
	graph = append(graph, pbBytes(5, int64Tensor("offset", nil, int64(size-5)))...)
	graph = append(graph, pbBytes(5, int64Tensor("expand_shape", []int64{1}, 2))...)
	graph = append(graph, pbBytes(11, pbValueInfo("input_ids", 7, 1, 2))...)
	graph = append(graph, pbBytes(11, pbValueInfo("attention_mask", 7, 1, 2))...)
	graph = append(graph, pbBytes(12, pbValueInfo("logits", 1, int64(size), int64(size)))...)
	return wrapModel(graph)
}
