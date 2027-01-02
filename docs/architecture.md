# Architecture

How MIMEFence is put together, where trust boundaries sit and what each part
does. For install steps, see [Run MIMEFence as a Postfix Milter](milter.md).
For threats and defences, see [Threat model](threat-model.md).

## Goals

- Local-first: message content never leaves the operator's server. There are no
  network calls, telemetry or external programs.
- MTA-neutral core: the scanner is pure Go with the standard library only and
  builds with `CGO_ENABLED=0`. Postfix is the first adapter, not a dependency
  of the core.
- Independent signal: prompt-injection risk is reported separately from spam,
  phishing and reputation filters. MIMEFence never claims to replace them.
- Non-destructive: message bodies, attachments, `ARC-*` headers and signed
  headers are never rewritten.
- Honest uncertainty: a failed or incomplete scan is `unavailable`, never
  `clean`. Delivery stays fail-open by default.

## Components

```
cmd/mimefence/            CLI entry point: scan, docscan, milter, report,
                          check, version, health
internal/adapter/milter/  Postfix Milter protocol server, header actions,
                          limits, timeouts, reload
internal/policy/          external-inbound boundary, modes, header contract,
                          block thresholds, per-recipient rules, decisions
internal/message/         MIME parsing, text extraction, HTML, archives, PDF
                          text, Unicode normalization, classifier input
internal/document/        standalone document scan and deeper OOXML/PDF layers
internal/inspect/         deterministic rules, Unicode checks, classifier
                          step, finding deduplication
internal/classifier/      classifier interface, chunk runner, thresholds
internal/classifier/onnx/ optional CGO/ONNX Runtime backend
internal/trap/            shadow-only sealed-context probe
internal/verdict/         structured verdict, finding and location model
internal/config/          JSON config parse and validation
internal/telemetry/       audit JSONL, evidence redaction, safe logging
packaging/                systemd, Postfix, Dovecot Sieve, logrotate,
                          Prometheus rules, Grafana dashboard, release build
testdata/                 sanitized corpora, fixtures and attachments
```

Dependencies point inward. The Milter adapter depends on the core; the core
never imports the adapter. `internal/classifier` defines the interface the
core uses; the ONNX backend sits behind a build tag and is linked only in the
optional `onnx` build.

## Message scan flow (Milter)

1. Postfix port-25 `smtpd` connects to the Milter Unix socket and sends the
   envelope, headers and body.
2. The adapter checks the trusted Postfix macros: only mail on service port 25
   without SASL authentication is external inbound. The `From:` domain and
   message headers are never used to decide this.
3. `internal/message` parses the MIME tree and builds separate text
   representations: visible text, hidden text (for example HTML hidden
   content), raw HTML evidence and a normalized classifier input. Attachments
   are read with bounded unpacking. The deeper document layers are added only
   when `milter.deep_documents` is on.
4. `internal/inspect` runs the deterministic pattern and Unicode rules over
   every segment. With a classifier configured, it also scores the normalized
   input in overlapping chunks with bounded concurrency and timeouts.
5. The result is a `verdict.Verdict`: `status` (`clean`, `suspicious` or
   `unavailable`), `findings` (rule ID, category, severity, title, redacted
   evidence, location) and an optional classifier summary.
6. `internal/policy` maps the verdict and effective mode to a decision
   (`continue`, `reject`, `quarantine` or `tempfail`) and the
   `X-MIMEFence-*` headers. Per-recipient rules resolve to the most
   restrictive mode; the first matching rule wins for one recipient.
7. The adapter removes sender-supplied `X-MIMEFence-*` headers, adds result
   headers when Postfix grants the header actions, writes the optional audit
   line and metrics, and replies to Postfix.

Shadow mode only adds informational headers. Enforce mode rejects suspicious
mail that meets the block threshold. Quarantine mode keeps delivery and marks
mail for the optional Dovecot Sieve rule. An unavailable scan continues
delivery by default, or tempfails when `milter.unavailable_action` is
`tempfail`.

## Standalone scans

`mimefence scan <file.eml>` parses one message and runs the same inspection
pipeline. `mimefence docscan <file>` runs `internal/document` on one `.docx`,
`.xlsx`, `.pptx`, `.pdf`, `.zip`, `.txt` or `.md` file and prints the same
verdict JSON. Both reuse `internal/inspect` so rule logic, Unicode checks and
suppression stay in one place. `internal/document` adds location fields
(`sheet`, `slide`, `page`, `feature`) and hidden-document categories.

`mimefence report` reads an audit log (and its rotated siblings) and simulates
block settings. It never reads message content because the audit log does not
store it.

## Trust boundaries

- **Postfix to Milter.** Postfix macros (`{daemon_port}`, `{auth_authen}`,
  `{auth_type}`) are trusted, because Postfix sets them. Everything in the
  message is untrusted data.
- **Message to scanner.** Headers, bodies, attachments, archive entries and
  document XML/PDF streams are untrusted. All parsing is bounded: file size,
  archive depth, entry count, entry bytes, total bytes, XML part bytes, PDF
  stream count/bytes/total, text bytes and scan time.
- **Milter to mailbox.** `X-MIMEFence-*` headers are in a reserved namespace.
  Sender-supplied reserved headers are removed. A reserved header covered by a
  `DKIM-Signature` `h=` tag cannot be removed without breaking the signature,
  so enforce and quarantine modes reject such external mail instead of
  trusting it.
- **Scanner to operator.** Audit lines and metrics contain metadata only, not
  bodies, subjects or headers. Finding evidence is short, whitespace-collapsed
  and redacted for email addresses.
- **Model supply chain.** Model weights are not stored in this repository or
  in release archives. Installs download them from a pinned upstream revision
  and verify SHA-256 hashes. See [Model provenance](model-provenance.md).

## Isolation and failure handling

- The core has no network access and never starts a subprocess. Document
  macros, scripts and JavaScript are never executed.
- ONNX Runtime runs in-process only in the optional `onnx` build. Its
  session memory pattern is disabled to bound native memory growth.
- A scan timeout, parser failure, panic, oversized message or unavailable
  classifier is reported as `unavailable`. With deterministic findings
  present, those findings are still reported.
- The Milter enforces connection, read, write, idle and scan timeouts, a
  connection limit and a message size limit. Large bodies spill to a temp
  file.
- The shadow trap runs only in shadow mode. It records an observational result
  (`TRP-001`) in the audit log and metrics and never changes the verdict,
  headers or delivery.
