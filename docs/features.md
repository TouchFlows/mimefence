# Features and design principles

## Features

- Scans email bodies, HTML and attachments for prompt-injection content.
- Reads text from zip, docx, xlsx, pptx and PDF attachments with bounded
  unpacking and stream limits.
- Explains each finding with a rule ID, category, severity, short evidence
  excerpt and location.
- Optional Fortress-XS ONNX classifier with chunked scans, per-chunk and total
  timeouts, and configurable thresholds.
- CLI scan command that prints a structured JSON verdict.
- Postfix before-queue Milter with `shadow`, `enforce` and `quarantine` modes.
- Per-recipient policy, block thresholds and block rule lists.
- Fail-open delivery by default, with optional `tempfail` when a scan is
  unavailable.
- Removes sender-supplied `X-MIMEFence-*` headers, rejects external mail with
  a DKIM-covered `X-MIMEFence-*` header in enforce and quarantine modes, keeps
  DKIM-signed headers, and never rewrites message bodies, `ARC-*` headers or
  signed headers.
- JSON-lines audit log with recipient redaction and log rotation.
- Shadow-to-enforce report with score ranges, rule counts and block simulation.
- Prometheus metrics for scan counters, tempfails and scan duration.
- SIGHUP reload of mode, policies, thresholds, timeouts, audit settings,
  metrics address and classifier settings without dropping the socket.
- Read, write, idle and connection timeouts so slow clients cannot hold a
  connection slot forever.
- Large message bodies spill to a temp file instead of staying in memory.
- Systemd readiness notification, service hardening, logrotate config and a
  `mimefence health` check for the Milter socket.

## Principles

- Local-first: message content never leaves the operator's infrastructure.
- MTA-neutral core: Postfix is the first adapter, not the product boundary.
- Independent signal: prompt-injection risk is separate from the spam score.
- Explainable findings: evidence categories and locations, not one number.
- Non-destructive: message bodies and attachments are never rewritten.
- Fail-open delivery: a scanner outage must not become a mail outage.
- Honest uncertainty: `scan-unavailable` is not `clean`.
- Defence in depth: detection is probabilistic and is one layer only.
