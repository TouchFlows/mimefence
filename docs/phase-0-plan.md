# MIMEFence plan

Source: `MIMEFence-agent-handoff.md` (27 Dec 2026). This file turns it into
work that can be carried out in order. One phase per chat; do not start a
phase before the previous one is reviewed.

## Fixed choices

- Name: MIMEFence. Product: local-first prompt-injection scanner for mail and
  documents before AI ingestion.
- Go module: `github.com/TouchFlows/mimefence`.
- Licence: Apache-2.0 for the code. Model weights and test data stay separate
  artefacts with their own licence records.
- Core stays MTA-neutral. The Milter adapter depends on the core, never the
  reverse. No CGO in the core: parser, rules, scoring, CLI and tests build and
  run without ONNX Runtime.
- First deployment: external inbound mail only, shadow mode, fail-open for
  delivery, `unavailable` is never reported as `clean`.

## Target

- Mail server: iRedMail on Ubuntu 24.04, 12+ cores, no GPU. Host confirmed:
  `ns3086` (`mx1.touchflows.com`); see `docs/phase-0-inventory.md`.
- Unknowns that Phase 0 must settle: Postfix version and `master.cf`
  overrides; Amavis version, ports, policy banks and reinjection path;
  DKIM/ARC verification and signing component; existing Milter configuration
  and order; Dovecot delivery mode (LMTP or LDA) and Sieve status; iRedMail
  release and local customisations; mail volume, size limits, peak
  concurrency; whether outbound mail crosses the Amavis reinjection service.

## Phases

### Phase 0: read-only inventory (done: `docs/phase-0-inventory.md`)

No packages installed, no models downloaded, no Postfix, Amavis, Dovecot or
iRedMail file edited, no service restarted, no mail flow changed.

Collect on the mail host:

- `postconf -n`, `postconf -M`, `postconf -P`
- `amavisd -V`, Amavis policy banks and reinjection settings
- `doveconf -n`, delivery mode and Sieve settings
- existing Milter configuration (Postfix `smtpd_milters`, `non_smtpd_milters`,
  `milter_default_action`)
- DKIM/ARC setup: Amavis, OpenDKIM, or other
- CPU, memory, disk, mail volume and message size limits

Deliverable: the eight items listed under "Agent instructions" in the
handoff, ending with a recommended external-only integration point, the
DKIM/ARC consequences, and a proposed change list with a rollback plan that
is not applied.

Decision this phase unlocks: which integration point (Milter on Amavis
reinjection, Milter on port-25 ingress, Amavis policy-bank integration, or a
separate after-queue filter).

### Phase 1: core scanner and CLI (done)

MIME parsing, separate representations for visible text, hidden text, raw
HTML evidence and normalised classifier input; HTML hidden-content and
Unicode obfuscation checks; deterministic pattern checks; structured
findings and verdicts; CLI scan of `.eml` files; versioned sanitized test
corpus and benchmark harness. No Milter, no ONNX.

Exit: `mimefence scan file.eml` returns a structured verdict and can run with
no classifier.

### Phase 2: classifier (done; Fortress-Base host comparison moved to Phase 4)

Classifier interface behind an optional backend; evaluate Fortress-XS v1
and Fortress-Base on the real host; ONNX Runtime via CGO only in this
optional build; chunking with overlap and offset mapping; bounded queue,
concurrency and timeout; thresholds calibrated against benign and attack
corpora. Raw model scores are not probabilities.

### Phase 3: MTA integration (done; live in quarantine mode; signed-mail checks passed)

Implement the adapter chosen in Phase 0; external inbound traffic only,
using trusted Postfix service boundaries and never the `From:` domain or a
sender-supplied `X-MIMEFence-*` header; verify DKIM/ARC, Amavis reinjection
and Dovecot header propagation with signed test mail. Deployed in shadow
mode first, then switched to quarantine mode in production (global
`milter.mode` is `quarantine`, with a shadow test recipient kept on
`shadow`).

Signed-mail result, ns3086, 28 Dec 2026 (`docs/smoke-signed-mail.sh`, run
1798499000-745258, exit 0): three rsa-sha256 messages (clean, suspicious,
forged `X-MIMEFence-Status`) sent through port 25 from 127.0.0.1.

- DKIM: the original signature on all three stored copies still verifies;
  original headers and body unchanged; no `ARC-*` header added.
- Amavis: all three passed port 10024, and its own DKIM check, after MIMEFence
  added its headers, is `pass`.
- Dovecot: all three stored in INBOX with one set of `X-MIMEFence-*` headers.
  The forged header was replaced by the real result.
- OpenDKIM logged no result for these three messages because localhost is in
  its internal-host list (`InternalHosts`). OpenDKIM skips internal hosts
  such as localhost: it signs their mail rather than verifying it. It does
  log real inbound mail. It runs before MIMEFence, so MIMEFence cannot affect
  it. The smoke script now reports this case as skipped, not as a warning. Not tested live: mail from an outside server,
  mail that already carries `ARC-*` headers, and delivery with the Milter
  stopped (`FAIL_OPEN=1`).

### Phase 4: production observation (done)

Agreed observation period; review false positives and negatives; tune rules
and thresholds; check latency and resource use; alert on partial and
unavailable scans.

Adversarial corpus review, 30 Dec 2026: `UNI-ZW` flags zero-width characters
only inside words and allows ZWNJ between Arabic-script letters (normal Persian
spelling). Pattern checks catch words split by line breaks or markup, HTML
entity or tag splits, fullwidth or Greek look-alike letters and soft hyphens.
The corpus tests fail CI on a status or rule mismatch, and each pattern rule
must have at least one corpus case.

Document introspection, 30 to 31 Dec 2026: standalone `docscan`, OOXML and PDF
hidden-channel checks, limits, Milter `milter.deep_documents` flag and shadow
trap are merged and deployed (PR #56 to #59). The 30-minute and 90-minute
shadow trials passed with no delivery or header change; the flag is off
again. See `docs/document-introspection-plan.md` for the result.

Classifier memory review, 31 Dec 2026: after a large slow scan the Milter
RSS rose in steps. A heap profile showed the Go heap stayed at about 29 MB;
the extra memory was the ONNX Runtime native arena. PR #62 disables the
session memory pattern. In the A/B runs the first-scan RSS step fell from
about +139 MB to about +90 MB and the second scan gave back about 20 MB,
with scan time unchanged (about 9.2 s for 150 KB). Disabling the CPU arena,
arena shrinkage and `kSameAsRequested` gave little benefit or made memory
worse; an arena cap caused out-of-memory scan errors and was rejected. The
change was deployed (`e57ad59f4fad`) and the shadow smoke check passed.

### Phase 5: user-facing protection (in progress)

Trusted `X-MIMEFence-*` headers; optional Dovecot Sieve rules; user guidance;
SOGo, Thunderbird and Outlook work (plan: `docs/phase-5-sogo-plan.md`).
Header contract locked in `TestHeaderContractComplete`. Quarantine smoke test
script `docs/smoke-quarantine.sh` added and run on ns3086. Outlook client
check still open (no Outlook on the Linux test host).

### Phase 6: FOSS release (CI and release tooling in place)

Architecture, threat model, model provenance and benchmark method are
published. CI has core, onnx, licences (SBOM and licence checks),
reproducible and signed jobs. Reproducible builds and signed releases are
verified locally with `act`. External security review and the GitHub
namespace, domain, package registry and trademark checks named in the handoff
are still open.

## Definition of done for the first useful release

The twelve conditions in section 17 of the handoff.

## Open questions for Mark

1. Host: answered — `ns3086`.
2. Local working copy: answered — `/mnt/projects/touchflows.com/touchflows-mimefence`
   on pop-mtamis.
3. Phase 0: answered — read-only inventory completed 27 Dec 2026; see
   `docs/phase-0-inventory.md`.
