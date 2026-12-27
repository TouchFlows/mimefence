# MIMEFence

Local-first inspection of untrusted content before AI ingestion.

MIMEFence is a small, standalone Go service that inspects incoming email for
prompt-injection content: instructions embedded in ordinary messages or
attachments that are meant to manipulate an AI assistant when a person later
asks that assistant to summarize, classify, or act on the mail.

It is a separate content-security signal. It does not replace spam, phishing,
malware, SPF, DKIM, DMARC, or reputation filtering.

## Status

Phase 1: core scanner and CLI. `mimefence scan file.eml` prints a structured
JSON verdict. No Milter and no ONNX classifier yet.

## Use

```bash
go build ./cmd/mimefence
./mimefence scan testdata/attacks/hidden-instruction.eml
```

The scanner emits `schema_version`, `status` (`clean`, `suspicious` or
`unavailable`) and explainable `findings`. A finding has a rule ID, category,
severity, short evidence excerpt and location.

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
