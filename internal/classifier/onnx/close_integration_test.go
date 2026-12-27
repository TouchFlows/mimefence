//go:build onnx && cgo

package onnx

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TouchFlows/mimefence/internal/classifier"
)

// writeSingleMatMulONNXModel writes a model whose single MatMul node is too
// large for ONNX Runtime to interrupt during the kernel. Termination only takes
// effect when the kernel returns.
func writeSingleMatMulONNXModel(t *testing.T, size int) string {
	t.Helper()
	weight := make([]byte, size*size*4)
	bits := math.Float32bits(0.25)
	for i := 0; i < size*size; i++ {
		binary.LittleEndian.PutUint32(weight[i*4:], bits)
	}
	proj := make([]byte, 2*size*4)
	for i := 0; i < 2*size; i++ {
		binary.LittleEndian.PutUint32(proj[i*4:], bits)
	}
	shape := make([]byte, 16)
	binary.LittleEndian.PutUint64(shape[0:8], uint64(size))
	binary.LittleEndian.PutUint64(shape[8:16], uint64(size))

	var nodes []byte
	add := func(node []byte) { nodes = append(nodes, pbBytes(1, node)...) }
	add(pbNode("Cast", []string{"input_ids"}, []string{"ids_f"}, pbIntAttr("to", 1)))
	add(pbNode("Cast", []string{"attention_mask"}, []string{"mask_f"}, pbIntAttr("to", 1)))
	add(pbNode("Add", []string{"ids_f", "mask_f"}, []string{"x"}))
	add(pbNode("MatMul", []string{"x", "proj"}, []string{"y"}))
	add(pbNode("Expand", []string{"y", "shape"}, []string{"z"}))
	add(pbNode("MatMul", []string{"z", "weight"}, []string{"logits"}))

	var graph []byte
	graph = append(graph, nodes...)
	graph = append(graph, pbString(2, "stuck")...)
	graph = append(graph, pbBytes(5, pbTensor("weight", []int64{int64(size), int64(size)}, 1, weight))...)
	graph = append(graph, pbBytes(5, pbTensor("proj", []int64{2, int64(size)}, 1, proj))...)
	graph = append(graph, pbBytes(5, pbTensor("shape", []int64{2}, 7, shape))...)
	graph = append(graph, pbBytes(11, pbValueInfo("input_ids", 7, 1, 2))...)
	graph = append(graph, pbBytes(11, pbValueInfo("attention_mask", 7, 1, 2))...)
	graph = append(graph, pbBytes(12, pbValueInfo("logits", 1, int64(size), int64(size)))...)

	var opset []byte
	opset = append(opset, pbVarint(2, 13)...)
	var model []byte
	model = append(model, pbVarint(1, 8)...)
	model = append(model, pbString(2, "mimefence-test")...)
	model = append(model, pbBytes(7, graph)...)
	model = append(model, pbBytes(8, opset)...)

	path := filepath.Join(t.TempDir(), "stuck.onnx")
	if err := os.WriteFile(path, model, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func waitForActiveScore(t *testing.T, s *scorer, result <-chan error) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		active := s.active
		s.mu.Unlock()
		if active > 0 {
			return
		}
		select {
		case err := <-result:
			t.Fatalf("Score returned before it was active: %v", err)
		default:
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("Score did not start")
}

func TestCloseDoesNotWaitForStuckRun(t *testing.T) {
	modelPath := writeSingleMatMulONNXModel(t, 4096)
	tokPath := filepath.Join(t.TempDir(), "tokenizer.json")
	if err := os.WriteFile(tokPath, []byte(miniTokenizerJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(Config{ModelPath: modelPath, TokenizerPath: tokPath, Threads: 1})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	closeOnCleanup(t, s)
	sc := s.(*scorer)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := s.Score(ctx, classifier.Chunk{})
		result <- err
	}()
	waitForActiveScore(t, sc, result)
	// Let the native run enter the MatMul kernel before requesting termination.
	time.Sleep(100 * time.Millisecond)

	cancel()
	time.Sleep(50 * time.Millisecond)
	select {
	case err := <-result:
		t.Fatalf("native run returned before Close: %v", err)
	default:
	}

	start := time.Now()
	if err := sc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Close took %v while a native run was stuck", elapsed)
	}
	if err := sc.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Score err = %v, want context canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Score did not return after the kernel finished")
	}
}
