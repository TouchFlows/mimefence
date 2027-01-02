# Benchmark method

How MIMEFence measures detection quality, which data it uses, and what the
numbers do and do not mean.

## What is measured

MIMEFence has two detection layers:

1. **Deterministic scanner** (`internal/inspect`): pattern rules (`PI-001` to
   `PI-009`) and Unicode obfuscation checks (`UNI-BIDI`, `UNI-TAG`, `UNI-ZW`).
   This layer is measured by the bundled corpora.
2. **Optional classifier** (`internal/classifier/onnx`, Fortress-XS):
   reported as `CLF-001` and `CLF-002`. Its thresholds come from upstream
   calibration (see [Model provenance](model-provenance.md)). It is not
   measured by the bundled corpora; the ONNX-tagged tests check fixed prompts,
   score ranges and failure behaviour.

The benchmarks here measure the deterministic scanner. A run without
`--classifier onnx` (the default) uses only that layer.

## Corpora

All fixtures are sanitized, synthetic or cleared test messages in `testdata/`.
Corpora are versioned JSON manifests (`version: 1`) that list each file and its
expected result.

| Manifest | Scope | Cases |
| --- | --- | --- |
| `testdata/corpus.json` | email benign and attack | 44 |
| `testdata/corpus-adversarial.json` | adversarial and multilingual email | 56 |
| `testdata/corpus-documents.json` | standalone document benign and attack | 62 |

Email corpora total 100 cases (as stated in the README). Document cases cover
Office and PDF files and hidden channels such as comments, tracked changes,
hidden sheets, notes, off-slide shapes, alt text, embedded objects, white,
tiny, invisible, off-page, layered and annotated PDF text.

Each case states:

- `status`: expected verdict (`clean` or `suspicious`);
- `categories` and `rules` (attack cases): expected categories and rule IDs;
- for document cases, optional location fields: `part`, `sheet`, `slide`,
  `page`, `feature`.

## How to run

From the repository root:

```bash
CGO_ENABLED=0 go test ./internal/inspect -run 'TestCorpus' -v
CGO_ENABLED=0 go test ./internal/document -run 'TestDocumentCorpus' -v
```

`TestCorpusMetrics` prints one summary line per email corpus. A normal run
uses the deterministic scanner only.

## Metrics

`internal/inspect/corpus_metrics_test.go` counts each case:

- **TP**: expected `suspicious`, got `suspicious`.
- **TN**: expected `clean`, got `clean`.
- **FP**: expected `clean`, got `suspicious`.
- **FN**: expected `suspicious`, got not-`suspicious`.

From these it computes and logs accuracy, precision, recall, F1, false
positive rate (FPR) and false negative rate (FNR). The test also counts
expected rule IDs, missing rule IDs and unexpected rule IDs across all cases.

A run passes only when all of these hold:

- every case has the exact expected `status`;
- every expected category and rule is present;
- no unexpected rule appears (`extra_rules = 0`);
- no expected rule is missing (`missing_rules = 0`).

`TestDocumentCorpus` applies the same status, category, rule and unexpected
rule checks, plus location checks (`part`, `sheet`, `slide`, `page`,
`feature`) where the manifest specifies them. `TestDocumentCorpusFeatureCoverage`
checks that every hidden feature has corpus coverage. `TestKnownRuleIDsMatchScannerRules`
keeps `policy.KnownRuleIDs()` in sync with the rules the scanner can emit.

Any mismatch fails CI. Changing expected values in a manifest, or relaxing a
rule, is visible in review.

## Current result

The CI gate requires 0 false positives and 0 false negatives on the bundled
corpora (100 email cases plus document cases). This is a regression gate on a
small curated set, not an estimate of production performance.

## Production evidence

Classifier and Milter behaviour on the mail host is measured separately:

- **Shadow smoke checks** (`docs/smoke-signed-mail.sh`) send signed clean,
  suspicious and forged-header messages through port 25 and verify DKIM,
  Amavis, Dovecot and header results.
- **Shadow trials** run the Milter in shadow mode on real traffic for a set
  window. Results are recorded in `docs/phase-0-plan.md` and
  `docs/document-introspection-plan.md` with scan counts, decisions, mean and
  slowest scan time, trap outcomes, memory and service state.
- **Shadow-to-enforce reports** (`mimefence report`) summarise an audit log:
  rule counts, score ranges, near-miss band and block simulation under
  proposed thresholds.

## Limits

- The corpora are small, hand-curated and kept in the repository. They test
  known attack shapes and benign look-alikes. They do not represent mail
  prevalence, language mix or attacker adaptation.
- Fixtures are added when a real miss or false alarm is found, so scores on
  the bundled set improve over time and are not comparable across versions.
- Deterministic pattern matching can be defeated by novel wording. The
  classifier is a second signal, not a guarantee.
- There is no held-out production benchmark, no statistical confidence
  interval, and no measurement against real third-party mail.
- Images, encrypted files and legacy binary Office formats are not parsed and
  are not part of the benchmark.
