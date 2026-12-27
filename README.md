# MIMEFence

Local-first inspection of untrusted content before AI ingestion.

MIMEFence is a small, standalone Go service that inspects incoming email for
prompt-injection content: instructions embedded in ordinary messages or
attachments that are meant to manipulate an AI assistant when a person later
asks that assistant to summarize, classify, or act on the mail.

It is a separate content-security signal. It does not replace spam, phishing,
malware, SPF, DKIM, DMARC, or reputation filtering.

## Status

Phases 1 and 2 are done: core scanner, CLI, optional classifier interface,
chunked bounded runner and optional ONNX Runtime CGO backend. The core builds
without CGO. Phase 3 MTA integration is next; there is no Milter yet.

## Use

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

The scanner emits `schema_version`, `status` (`clean`, `suspicious` or
`unavailable`) and explainable `findings`. A finding has a rule ID, category,
severity, short evidence excerpt and location.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main` and on pull requests:

- `core`: CGO-disabled build, vet and tests.
- `onnx`: installs ONNX Runtime 1.30.0 and runs the ONNX-tagged tests with the
  race detector, including the real Fortress-XS model test.

## Principles

- Local-first: message content never leaves the operator's infrastructure.
- MTA-neutral core: Postfix is the first adapter, not the product boundary.
- Independent signal: prompt-injection risk is separate from the spam score.
- Explainable findings: evidence categories and locations, not one number.
- Non-destructive: message bodies and attachments are never rewritten.
- Fail-open delivery: a scanner outage must not become a mail outage.
- Honest uncertainty: `scan-unavailable` is not `clean`.
- Defence in depth: detection is probabilistic and is one layer only.

## Repository layout

```
cmd/mimefence/           service entry point
internal/adapter/milter/ Postfix Milter adapter
internal/message/        MIME parsing and content extraction
internal/inspect/        deterministic detection pipeline
internal/classifier/     optional classifier interface (onnx backend)
internal/policy/         external-only and verdict policy
internal/verdict/        structured verdict model
internal/config/         configuration loading
internal/telemetry/      metrics and safe logging
models/                  pinned model artefacts (separate licences)
configs/                 example configuration
packaging/systemd/       systemd unit and hardening
testdata/                sanitized fixtures (benign, attacks, attachments)
docs/                    design, plan, integration guides
```

The inspection core must be callable without Postfix or an MTA.

## License

Apache-2.0. Model weights and datasets are separate artefacts with their own
licences and attribution.
