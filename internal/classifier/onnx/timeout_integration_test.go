//go:build onnx && cgo

package onnx

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
)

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
	out = append(out, pbString(8, name)...)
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

func writeSlowONNXModel(t *testing.T) string {
	t.Helper()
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

	var opset []byte
	opset = append(opset, pbVarint(2, 13)...)
	var model []byte
	model = append(model, pbVarint(1, 8)...)
	model = append(model, pbString(2, "mimefence-test")...)
	model = append(model, pbBytes(7, graph)...)
	model = append(model, pbBytes(8, opset)...)

	path := filepath.Join(t.TempDir(), "slow.onnx")
	if err := os.WriteFile(path, model, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestScoreTimeoutTerminatesONNXRuntime(t *testing.T) {
	dir := t.TempDir()
	modelPath := writeSlowONNXModel(t)
	tokPath := filepath.Join(dir, "tokenizer.json")
	if err := os.WriteFile(tokPath, []byte(miniTokenizerJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	scorer, err := Open(Config{ModelPath: modelPath, TokenizerPath: tokPath, Threads: 1})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	closeOnCleanup(t, scorer)

	const timeout = 200 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := scorer.Score(ctx, classifier.Chunk{})
		result <- err
	}()
	select {
	case err := <-result:
		t.Fatalf("Score returned before the timeout: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Score err = %v, want context deadline exceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Score did not return after the timeout")
	}
}
