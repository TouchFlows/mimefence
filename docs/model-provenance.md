# Model provenance

MIMEFence has an optional prompt-injection classifier. The core scanner and the
default release packages work without it. This document records where the
model comes from, what is pinned, and how to verify it.

## Model

- Name: Fortress-XS, version 1 (`version: 1` in its `fortress.json`).
- Upstream project: <https://huggingface.co/gantrly/fortress-xs>.
- Pinned revision: `b16186942310c6c49b854fe5c8432a92e41a0373`.
- Base model: `microsoft/deberta-v3-xsmall` at commit
  `4b419818330868dff6a60ad3e6b1c730f8b8c0c6`.
- Upstream licence: Apache-2.0, as stated on the upstream model card.
- Upstream code commit recorded in `fortress.json`: `c0b0a81`.

The pinned revision is used for all MIMEFence installs and CI runs. A newer
revision of the upstream model (for example Fortress-XS 2.0.0) is a different
model with different scores and thresholds and is not used by this version of
MIMEFence until it is evaluated and pinned.

## Files and checksums

The repository does not contain model weights or the tokenizer, and release
archives and `.deb` packages do not include them. They are downloaded from the
pinned revision and checked with SHA-256 before use:

| File | SHA-256 |
| --- | --- |
| `model.int8.onnx` | `fa87fecd9bce2bca8ad1e4363fe33f255dde7741a2bb99ed09b262a670413632` |
| `tokenizer.json` | `6e071433b53f3d8900c5753325e27d698ececb778454ea7f413e46183e77f5b5` |

Download base:
`https://huggingface.co/gantrly/fortress-xs/resolve/b16186942310c6c49b854fe5c8432a92e41a0373/`.

The same revision and hashes are used in `.github/workflows/ci.yml` and
`docs/install-onnx-host.sh`. `docs/install-onnx-host.sh` installs the files
under `/var/lib/mimefence/models/fortress-xs/` (readable by group `postfix`)
and stops if a checksum does not match.

## Runtime

- ONNX Runtime 1.30.0 (x86_64 Linux build), pinned in CI and
  `docs/install-onnx-host.sh`.
- Tarball SHA-256:
  `a5ed5a3cac51fbb2e90da632ae43d19212faaa20e76484e62bcb7c23ddb3b3fd`.
- The ONNX backend is compiled with `CGO_ENABLED=1 go build -tags onnx` and
  links `libonnxruntime`. The default release binaries and `.deb` packages are
  built with `CGO_ENABLED=0` and do not include the classifier.

## Model contract

- Inputs: `input_ids` and `attention_mask`, int64.
- Output: `logits` with two raw outputs in order: output 0 `attack`, output 1
  `harmful`.
- Scores are raw log-odds (logits), not probabilities. They are compared with
  thresholds directly.
- The DeBERTa-v3-xsmall model has a maximum of 512 tokens. Longer text is
  split into overlapping chunks by MIMEFence's chunk runner: 1800 runes per
  chunk, 200 runes overlap, mapped back to rune offsets. The tokenizer
  converts runes to token IDs for the model. The highest raw score per output
  and its source chunk are reported.
- Default thresholds come from the upstream `fortress.json` at the pinned
  revision, calibrated at 1% false positives on 16,284 ordinary user messages
  (the calibration half of oasst1, scored with the PyTorch model):

  | Output | Rule ID | 1% FPR threshold |
  | --- | --- | --- |
  | `attack` | `CLF-001` | `2.7634` |
  | `harmful` | `CLF-002` | `1.1479` |

  Only the `attack` and `harmful` thresholds can be overridden per output in
  the config file. The upstream `fortress.json` also lists 0.1% and 5% FPR
  thresholds (`attack`: 7.5544 / -4.1197, `harmful`: 7.2574 / -4.4277) as
  reference values for operators who tune thresholds; they are not
  independently configurable via the config file.

## Verification

- CI (`onnx` job) downloads the pinned files, verifies both SHA-256 hashes,
  checks that the ONNX Runtime `LICENSE` is MIT and that the model card
  declares Apache-2.0, and runs the ONNX-tagged tests with the race detector,
  including the real model test (`TestFortressRealModel`) and the large-scan
  memory test.
- The release SBOM lists Fortress-XS (Apache-2.0) and ONNX Runtime 1.30.0
  (MIT) as components. Their licence ids are checked from
  `packaging/release/external-components.tsv`.
- Locally:

  ```bash
  MIMEFENCE_FORTRESS_MODEL=model.int8.onnx \
  MIMEFENCE_FORTRESS_TOKENIZER=tokenizer.json \
  CGO_ENABLED=1 go test -tags onnx ./internal/classifier/onnx
  ```

- Real-model tests print the linked ONNX Runtime version when a score check
  fails.

## Shadow trap

The optional shadow trap (`internal/trap`) reuses the same Fortress-XS
classifier and thresholds. It adds per-request random canary and bait strings
to clean mail whose score is near a threshold and checks whether the label
changes. It reports `TRP-001` to the audit log and metrics only, in shadow
mode only. It never changes a verdict, score or header, and it does not send
content to the model vendor or any other service.

## Known gaps

- The upstream model card and `fortress.json` are the only provenance records
  kept here. A local copy of the model card, its licence text and the training
  data manifest is not yet committed in this repository.
- `fortress.json` records a training-data manifest hash; MIMEFence does not
  verify it at runtime.
- Model behaviour is not covered by the bundled deterministic corpora. The
  real-model test checks fixed prompts and score ranges, not a broad corpus.
