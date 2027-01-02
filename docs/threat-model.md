# Threat model

This document states what MIMEFence protects, against whom, and where it does
not help. It covers the scanner and the Postfix Milter adapter. It does not
cover the operator's MTA, spam filter, DNS or endpoint configuration.

## Security objectives

1. Prompt-injection content in external inbound mail is detected and explained
   to the operator and mailbox user.
2. Detection never breaks mail delivery or message integrity by default.
3. Message content and recipient addresses do not leak into logs or metrics
   beyond the configured settings.
4. Untrusted message content cannot crash, exhaust or take over the scanner or
   the mail host.
5. The scan result shown to a user or a Sieve rule cannot be forged by the
   sender.

## Assets

- Mail delivery and message bodies, attachments, `DKIM-Signature`, `ARC-*`
  and other signed headers.
- The operator's audit log, metrics and configuration.
- The mail host's CPU, memory, disk and file descriptors.
- The mailbox user and any AI assistant that later reads the mail.
- The scanner binary and model supply chain.

## Adversaries and trust boundaries

**Untrusted: external sender.** Controls the message: headers, MIME structure,
HTML, attachments, archives, Office XML and PDF content. Can craft malformed,
oversized, deeply nested or obfuscated input. Cannot set Postfix macros.

**Untrusted: network and intermediate MTAs.** May add headers, including
`X-MIMEFence-*` headers, and change content outside signed parts.

**Trusted: Postfix on the mail host.** Supplies the port and SASL macros that
define external inbound mail, and enforces Milter reject/tempfail actions.

**Trusted: Milter and scanner.** Run as a dedicated user (`mimefence`) in a
hardened systemd unit with a private temp directory and restricted write
paths. Only the Milter and group `postfix` can reach the socket.

**Trusted: operator.** Controls configuration, model files, block settings and
mode. A compromised operator host is out of scope.

**Trusted after Milter processing: mailbox headers.** Sieve matches
`X-MIMEFence-*` headers only after the Milter has removed sender-supplied
values. See the residual risk for shadow mode below.

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| Sender forges `X-MIMEFence-*` headers to fool a user or Sieve rule | Reserved header namespace; sender-supplied values are removed before result headers are added. A DKIM-covered reserved header is rejected in enforce and quarantine modes. If change-header action is not granted, no result headers are added. |
| Sender spoofs the external boundary (for example a header or `From:` domain) | Boundary uses only Postfix macros: port 25 and no SASL authentication. |
| Prompt injection hidden in HTML, attachments, Office comments, tracked changes, hidden sheets, speaker notes, alt text, PDF white/tiny/invisible/off-page text, layers or annotations | Deterministic rules run on visible and hidden segments. Hidden document channels use the `hidden-document` category with high severity. Deeper document layers in the Milter are behind `milter.deep_documents` (off by default). |
| Obfuscation bypasses matching (markdown splits, line breaks, inline tags, HTML entities, fullwidth, soft hyphens, homoglyphs, bidi/tag/zero-width characters) | Normalization, split-word variants and Unicode checks in `internal/inspect`. |
| Quoted or discussed instruction text causes false alarms | Negation and discussion suppression for `PI-001`; descriptive-text suppression for `PI-005`. |
| Malicious archive or document exhausts CPU, memory or disk | Bounded parsing and `LimitReader` checks for depth, entries, entry bytes, total bytes, XML parts, PDF streams and text. Attachment limits can be set in the `document` config section. Scan timeouts at chunk, total and Milter scan levels. |
| Oversized message or slow client holds a connection slot | Message size limit, body spill to a temp file, per-connection and per-packet timeouts and a connection limit. |
| Scanner crash, panic or timeout stops mail | Panic-safe scan path reports `unavailable`; delivery continues by default. Optional `unavailable_action=tempfail` asks Postfix to defer. |
| Failed scan shown as `clean` | `unavailable` is a separate status and is never converted to `clean`; a classifier failure with no deterministic findings makes the scan `unavailable`. |
| Message content or recipients leak into logs or metrics | Audit lines store metadata and short redacted evidence only. Recipient redaction is optional. Metrics have counters and histograms, no content. |
| Signed headers or DKIM/ARC break | Bodies, attachments, `ARC-*` and signed headers are never rewritten. Signed-mail smoke checks confirm DKIM still verifies after the Milter. |
| Malicious document macros or scripts run | Macros, scripts and JavaScript are never executed; there are no subprocess calls. |
| Tampered model or runtime download | Model and ONNX Runtime are downloaded from pinned revisions with SHA-256 checks in CI and `docs/install-onnx-host.sh`. |
| Shadow trap changes a verdict or blocks mail | Trap runs in shadow mode only and is observational; its `TRP-001` result is never applied to headers, status or delivery. |

## Out of scope and known limits

- **Detection is probabilistic.** A missed attack or a false alarm is not a
  vulnerability. The bundled corpora are small and curated; see
  [Benchmark method](benchmark-method.md).
- **Images and scanned PDFs.** Text inside images is not read. OCR needs a
  new dependency and is intentionally out of scope.
- **Encrypted or password-protected files** are reported `unavailable`, not
  inspected.
- **Legacy binary Office formats** (`.doc`, `.xls`, `.ppt`, OLE `.bin`),
  RTF, ODF, OneNote, iWork and MHTML are not parsed. Plain HTML files are
  covered in email scanning, not in `docscan`.
- **Spam, phishing, malware, SPF, DKIM, DMARC and reputation** are handled by
  other components.
- **Shadow mode does not remove a DKIM-covered forged `X-MIMEFence-*` header.**
  The header is kept so DKIM verification still passes, and no result headers
  are added. In shadow mode the message is still delivered; a user or rule
  that trusts those headers must account for this. Enforce and quarantine
  modes reject such mail.
- **Non-external mail** (other ports or SASL-authenticated) is not scanned and
  gets no headers. Sender-supplied forged headers are still removed when
  change-header action is granted.
- **Connection limit.** Above `max_connections`, new connections close and
  Postfix `milter_default_action` (fail-open `accept` in the recommended
  config) delivers without MIMEFence headers.
- **No independent security review has been completed yet.** Do not claim
  production-grade protection until an external review is done.

## Reporting

Report a security flaw privately as described in [SECURITY.md](../SECURITY.md).
Do not open a public issue for a crash, resource exhaustion, forged header,
log leak or a failed scan reported as `clean`.
