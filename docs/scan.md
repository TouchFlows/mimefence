# Scanning and the optional classifier

```bash
go build ./cmd/mimefence
./mimefence scan testdata/attacks/hidden-instruction.eml
./mimefence scan --classifier onnx testdata/benign/plain.eml
# Fortress-XS with the example config
./mimefence scan --config configs/mimefence.json testdata/benign/plain.eml
```

The classifier is optional. `--classifier onnx` requests the optional
backend; when it is not available, deterministic findings are kept and a scan
with no findings is reported as `unavailable`, never `clean`. Classifier
scores are raw model scores, not probabilities. `--config` loads classifier
settings and per-output thresholds; built-in defaults use Fortress-XS thresholds
at 1% false positives (`attack` 2.7634, `harmful` 1.1479). The example config
expects the model and tokenizer under `models/fortress-xs/`; put the files
there or set `model` and `tokenizer` in your own config.

Building the optional backend needs ONNX Runtime 1.30.0 headers and a matching
`libonnxruntime` on the CGO include and library path:

```bash
CGO_ENABLED=1 go build -tags onnx ./cmd/mimefence
```

The ONNX backend uses the Fortress token-id contract: int64 inputs
`input_ids` and `attention_mask`, and output `logits` (output 0 is attack,
output 1 is harmful). Both scores are checked against their own thresholds.
Pass `--tokenizer` or configure `tokenizer` with a HuggingFace `tokenizer.json`;
the built-in loader supports the Fortress/DeBERTa-v3 Unigram tokenizer.

Classifier limits come from the config file (`threads`, `timeout`,
`total_timeout`) or the CLI flags `--threads`, `--timeout` and
`--total-timeout`. `timeout` limits each chunk; `total_timeout` limits the
whole scan. The optional real-model test runs when its paths are set:

```bash
MIMEFENCE_FORTRESS_MODEL=model.int8.onnx \
MIMEFENCE_FORTRESS_TOKENIZER=tokenizer.json \
CGO_ENABLED=1 go test -tags onnx ./internal/classifier/onnx
```

Use ONNX Runtime 1.30.0 locally, the same version as CI, so local score
checks match CI. The real-model test prints the linked runtime version when a
score check fails.

The scanner emits `schema_version`, `status` (`clean`, `suspicious` or
`unavailable`) and explainable `findings`. A finding has a rule ID, category,
severity, short evidence excerpt and location.
