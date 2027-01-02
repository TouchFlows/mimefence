# MIMEFence

Local-first inspection of untrusted content before AI ingestion.

MIMEFence is a small, standalone Go service that inspects incoming email for
prompt-injection content: instructions embedded in ordinary messages or
attachments that are meant to manipulate an AI assistant when a person later
asks that assistant to summarize, classify, or act on the mail.

It is a separate content-security signal. It does not replace spam, phishing,
malware, SPF, DKIM, DMARC, or reputation filtering.

[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub-ea4aaa?logo=github)](https://github.com/sponsors/marktamis)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy_Me_a_Coffee-Support-FFDD00?logo=buy-me-a-coffee&logoColor=000)](https://buymeacoffee.com/marktamis)

## Features

- Scans email bodies, HTML and attachments for prompt-injection content.
- Detects instruction patterns in English and other languages, with bypass-resistant
  matching across markdown emphasis, line breaks, inline HTML tags, HTML entities,
  fullwidth text, soft hyphens and zero-width characters.
- Folds mixed Latin, Cyrillic and Greek homoglyphs and detects Unicode
  obfuscation such as bidirectional overrides, invisible tags and zero-width
  characters. Zero-width non-joiner (ZWNJ) between Persian letters is allowed.
- Suppresses quoted or discussed instruction text to avoid false positives.
- Ships benign/attack and adversarial corpora with metrics tests (100 cases,
  0 false positives and 0 false negatives).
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
- Prometheus metrics for scan counters, tempfails, scan duration, per-rule
  matches and per-decision counts.
- SIGHUP reload of mode, policies, thresholds, timeouts, audit settings,
  metrics address and classifier settings without dropping the socket.
- Read, write, idle and connection timeouts so slow clients cannot hold a
  connection slot forever.
- Large message bodies spill to a temp file instead of staying in memory.
- Systemd readiness notification, service hardening, logrotate config and a
  `mimefence health` check for the Milter socket.
- Pre-start config check (`mimefence check`) and build version command.

## Status

Core scanner, CLI, optional classifier interface, chunked bounded runner,
optional ONNX Runtime CGO backend, Milter adapter, audit logging, metrics and
reporting are done. MIMEFence runs in quarantine mode on TouchFlows' own mail
server (global `milter.mode` is `quarantine`; a dedicated shadow test
recipient keeps mode `shadow`). The core builds without CGO. The scanner also
reads text from zip, docx, xlsx, pptx and PDF attachments with bounded
unpacking and stream limits.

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

Use ONNX Runtime 1.30.0 locally, the same version as CI, so local score
checks match CI. The real-model test prints the linked runtime version when a
score check fails.

The scanner emits `schema_version`, `status` (`clean`, `suspicious` or
`unavailable`) and explainable `findings`. A finding has a rule ID, category,
severity, short evidence excerpt and location.

## Milter (Phase 3)

`mimefence milter` serves a Postfix before-queue Milter on a Unix socket. It
runs in `shadow` (default), `enforce` or `quarantine` mode. Shadow mode adds
informational `X-MIMEFence-*` headers to scanned mail and never changes
delivery. Enforce mode does the same, but rejects suspicious mail (Milter
reject, 550) while still letting clean and unavailable mail through.
Quarantine mode adds the same headers and keeps delivery. Suspicious mail that
meets the block threshold gets `X-MIMEFence-Mode: quarantine`,
`X-MIMEFence-Status: suspicious` and `X-MIMEFence-Decision: quarantine`, so a
Sieve rule can move it to a quarantine folder. Suspicious mail below the
threshold gets `X-MIMEFence-Decision: continue` and stays in the inbox. It never
discards mail. It does not tempfail by default; an operator can opt in with
`milter.unavailable_action` when a scan is unavailable.

```
mimefence milter [--config path] [--socket path] [--mode shadow]
  [--scan-timeout duration] [--max-message-bytes n] [--max-connections n]
  [--connection-timeout duration] [--unavailable-action continue|tempfail]
  [--audit-log path] [--audit-redact-recipients] [--metrics-addr addr]
  [--block-min-severity medium|high] [--block-rules ids]
  [--classifier off|onnx] [--model path] [--tokenizer path] [--threads n]
  [--timeout duration] [--total-timeout duration]
```

`--config` loads both the `classifier` and `milter` sections. `--socket`,
`--mode`, `--scan-timeout`, `--max-message-bytes`, `--max-connections`,
`--connection-timeout`, `--unavailable-action` and `--audit-log` override the
matching `milter` fields. Defaults are
`/var/spool/postfix/mimefence/mimefence.sock`, `shadow`, `30s`,
`67108864` bytes (64 MiB), `64` connections, a `2m` connection timeout and
`continue` for unavailable scans. `milter.read_timeout` (default `5s`) bounds
one Milter packet, `milter.write_timeout` (default `5s`) bounds one Milter
response, and `milter.idle_timeout` (default `5m`) bounds the wait for the next
packet on a connection. `milter.connection_timeout` (default `2m`) also caps
those read and write waits. `--mode` accepts `shadow`, `enforce` or
`quarantine`. The classifier flags match `mimefence scan`.
`--audit-log` (or `milter.audit_log`) writes one JSON line per handled
message with queue ID, recipients, mode, status, findings, rule IDs and
severities, decision, classifier scores and duration. It never logs message
content. An empty value disables it.
- Per-recipient policy: `milter.recipient_policies` is an ordered JSON array of
  `{ "match": "...", "mode": "..." }` rules. `match` can be an exact address,
  `@domain`, `*@domain`, or `*`. The first match wins for a recipient;
  unmatched recipients use the global `milter.mode`. Across recipients the most
  restrictive mode wins. A rule can set a less restrictive mode than the
  global mode. Mode `skip` means do not scan that
  recipient. If all recipients resolve to `skip`, the message is not scanned.
  Duplicate patterns are rejected. A rule may also set `block_min_severity`
  (`medium` or `high`) and `block_rules` to override the global block
  threshold and rule filter for matching recipients. An empty value keeps the
  global setting. Unknown or duplicate IDs in a rule's `block_rules` log a
  warning, the same way as the global list.
- Block threshold: `milter.block_min_severity` is `medium` (default, any finding
  meets the threshold) or `high`. In enforce mode, suspicious mail that meets
  the threshold is rejected. In quarantine mode, it gets decision `quarantine`;
  suspicious mail below the threshold gets decision `continue`.
  `milter.block_rules` limits blocking and quarantine to the listed rule IDs.
  The status header still reports the true scan status. The decision header and
  the audit log `decision` field state what the Milter did: `continue` when
  suspicious mail is below the threshold, `reject` when enforce mode blocks it,
  `quarantine` when quarantine mode marks it for Sieve, and `tempfail` when an
  unavailable scan is deferred by `unavailable_action=tempfail`. Known
  rule IDs are `PI-001` to `PI-009`, `UNI-BIDI`, `UNI-TAG`, `UNI-ZW`, `CLF-001`,
  `CLF-002` and `TRP-001`. Unknown or duplicate IDs in `milter.block_rules` log a
  warning at startup and on reload, and do not stop the Milter. `--block-rules`
  warns the same way.
- Audit log privacy and rotation: `milter.audit_redact_recipients` hides local
  parts (for example `u***@example.org`). Send `SIGHUP` to reopen the audit log
  after rotation and to reload mode, recipient policy, thresholds, timeouts,
  limits, audit log path, recipient redaction, metrics address and the
  classifier backend, model, tokenizer and classifier timeouts from the config
  file. CLI flags still win over the reloaded file. A reload that cannot build
  the new classifier keeps the old one and logs the error.
  `packaging/logrotate/mimefence-audit` rotates `/var/log/mimefence/audit.jsonl`
  and sends the reload signal.
- Connection timeout: `milter.connection_timeout` (default `2m`) sets a cap
  on the idle read and write deadline for each Milter packet, so a slow client
  cannot hold a connection slot forever. `read_timeout`, `write_timeout` and
  `idle_timeout` apply when they are shorter.
- Unavailable action: `milter.unavailable_action` is `continue` (default,
  fail-open) or `tempfail`. With `tempfail`, external mail whose scan is
  unavailable gets a Milter tempfail response, so Postfix defers it. Mail that
  exceeds `max_message_bytes` also becomes `unavailable`; do not combine a
  small limit with `tempfail` unless deferral is intended.
- Metrics: `--metrics-addr 127.0.0.1:9090` serves Prometheus text at `/metrics`
  with the scan counters, the tempfail counter, a scan-duration histogram,
  `mimefence_milter_rule_matches_total{mode,rule}` for each rule found in a
  scanned message, `mimefence_milter_decisions_total{mode,decision}` for
  each Milter decision, and `mimefence_process_resident_memory_bytes` for the
  process resident memory including the ONNX Runtime arena. `rule_matches`
  counts a rule once per message.
  Leave it empty to disable the listener. The listener has short read and write
  timeouts, and `SIGHUP` moves it when the configured address changes; if the
  new address cannot be opened, the old listener keeps serving. Useful alerts
  are any increase in `mimefence_milter_unavailable_total` when
  `unavailable_action=tempfail`, any increase in
  `mimefence_milter_tempfailed_total`, and a jump in the scan duration
  histogram.
- Startup readiness: `mimefence-milter.service` uses `Type=notify`, and the
  Milter sends `READY=1` after the socket is listening, so Postfix waits for
  the socket.
- Large messages: a body larger than 1 MiB is spilled to a temp file instead
  of staying in memory, then read back for the scan and removed. Under systemd
  the spill file is in the service's private `/tmp` (`PrivateTmp=true`).

Behavior:

- `mimefence milter` exits at startup when the configured ONNX classifier cannot load. It prints the clear error `mimefence: classifier: onnx backend cannot load: <cause>` and returns exit code 2. This makes a broken classifier config visible before Postfix depends on the service. The `mimefence scan` command keeps the unavailable fallback and does not exit.
- Only external inbound mail is scanned. That means the trusted Postfix
  port-25 service (`{daemon_port}` is `25`) without SASL authentication
  (`{auth_authen}` is empty). The `From:` domain and message headers are never
  used to decide this.
- When Postfix grants change-header action, every handled message has
  sender-supplied `X-MIMEFence-*` headers removed (case-insensitive). This
  applies to non-external mail passed to the Milter as well. The exception is
  a sender-supplied reserved header covered by a `DKIM-Signature` `h=` tag:
  removing it would break the DKIM signature. In `enforce` and `quarantine`
  modes the Milter rejects external inbound mail with such a header, so a
  forged `X-MIMEFence-*` value never reaches Sieve or the mailbox. Shadow mode
  never changes delivery, and non-external mail is not rejected: the covered
  header is kept and no result headers are added. Uncovered reserved headers
  are still removed.
- Scanned mail gets these headers when Postfix grants add-header action, and
  only when change-header action was granted or no reserved header was
  present:
  - `X-MIMEFence-Version: 1`
  - `X-MIMEFence-Mode: shadow`
  - `X-MIMEFence-Status: clean`, `suspicious` or `unavailable`
  - `X-MIMEFence-Decision: continue`, `reject` or `quarantine`
  - `X-MIMEFence-Findings: <count>`
  - `X-MIMEFence-Rules: <comma-separated rule IDs>` (only when findings exist)
- Non-external mail is not scanned and gets no `X-MIMEFence-*` result headers.
- A timeout, scanner error, panic or MIME parse failure is reported as
  `unavailable`, never `clean`. By default delivery always continues; with
  `milter.unavailable_action=tempfail` the Milter tempfails external mail with
  an unavailable result and adds no result headers.
- If change-header action is not granted and a sender-supplied reserved header
  is present, no result headers are added, so a forged header is not left next
  to a valid result.
- If a message exceeds `max_message_bytes`, buffering stops at the limit and
  the scan is skipped. External mail gets `X-MIMEFence-Status: unavailable`
  and delivery continues. The DKIM-covered header rules above still apply:
  enforce and quarantine modes still reject such mail, and shadow mode keeps
  the covered header without adding result headers.
- If too many sender-supplied `X-MIMEFence-*` headers arrive to track safely,
  delivery still continues, but no result headers are added. This keeps
  untracked forged headers from being mixed with a valid result.
- If `max_connections` connections are active, a new connection is closed at
  once. With Postfix `milter_default_action = accept`, delivery continues
  without MIMEFence headers. An existing connection keeps working.
- A connection closes when no packet starts within `idle_timeout`, when a
  started packet does not arrive within `read_timeout`, or when a response
  cannot be sent within `write_timeout`. Closing frees the connection slot.
  Send `SIGHUP` to reload the timeouts.
- An omitted `read_timeout`, `write_timeout` or `idle_timeout` uses the default.
  A value of `0`
  for `max_message_bytes` or `max_connections` means use the default. Negative
  values are rejected.
- It never adds, removes or changes `ARC-*` headers, signed headers such as
  `DKIM-Signature`, or body content.

## Install from the Debian package

Releases include a `.deb` for `amd64` and `arm64`, built without the ONNX
classifier, and a CycloneDX 1.5 SBOM named `mimefence_<version>.cdx.json` that
lists the binary contents, Fortress-XS and ONNX Runtime. Download them with
`SHA256SUMS` and `SHA256SUMS.asc`, then:

```bash
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install ./mimefence_*.deb
sudo runuser -u mimefence -g postfix -- mimefence check --config /etc/mimefence/mimefence.json
sudo systemctl enable --now mimefence-milter.service
sudo mimefence health
```

Verify the release before installing it:

```bash
gpg --import KEYS
packaging/release/verify-release.sh .
```

The release key fingerprint is `7DDA 4726 E566 D58B AED7  7CB6 5654 8D6C E1F3 E2CC`.

The package does not start the service or change Postfix. To attach the Milter,
follow the Postfix steps under Install notes. Its config uses shadow mode, turns
the classifier off and hides recipient names in the audit log.

If you installed MIMEFence by hand before, remove
`/etc/systemd/system/mimefence-milter.service` and `/usr/local/bin/mimefence`
first. Otherwise systemd keeps running the old binary. When `apt` asks about
`/etc/mimefence/mimefence.json`, keep your own version. If that config uses the
ONNX classifier, do not use this package: the service would refuse to start.

Install notes:

- Put the binary at `/usr/local/bin/mimefence` and the config at
  `/etc/mimefence/mimefence.json`. Use absolute model and tokenizer paths in
  that config. The service runs as user `mimefence` with group `postfix`, so
  the config and model files must be readable by that user or group.
- `packaging/systemd/mimefence.conf` installs as `/etc/sysusers.d/mimefence.conf`
  and creates the `mimefence` service user (`/usr/sbin/nologin`). Postfix must
  already be installed so group `postfix` exists.
- `packaging/systemd/mimefence-milter.tmpfiles.conf` installs as
  `/etc/tmpfiles.d/mimefence-milter.conf` and creates
  `/var/spool/postfix/mimefence` and `/var/log/mimefence` as
  `mimefence:postfix` with mode `0750`. The Milter creates the socket in the
  first directory with mode `0660`, so only `mimefence` and group `postfix` can
  connect. The audit log can be `/var/log/mimefence/audit.jsonl`.
- `packaging/logrotate/mimefence-audit` installs as
  `/etc/logrotate.d/mimefence-audit` and rotates the audit log by sending
  `SIGHUP`.
- The unit uses `ProtectSystem=strict`, restricts address families and grants
  write access only to `/var/spool/postfix/mimefence` and
  `/var/log/mimefence`.
- `ProtectHome=true` and `ProtectSystem=strict` make `/home`, `/root` and most of
  the filesystem read-only. Keep config and model paths under `/etc`, `/opt`,
  `/var/lib` or `/usr/local`, not under a home directory.
- A host smoke-check script is included at `docs/smoke-signed-mail.sh` for the
  signed-mail path.
- Touchflows deploy handles this native systemd service through its
  `go_systemd` preset, and a push to `main` triggers a deploy.
  `docs/deploy-ns3086.sh [git-ref]` is a manual fallback from a machine with
  SSH access to the `NS3086` host alias. The script builds with ONNX Runtime
  1.30.0, backs up the old binary, installs the new binary, restarts the
  Milter and runs `mimefence health`.
- `docs/install-onnx-host.sh` installs ONNX Runtime 1.30.0 and the
  Fortress-XS model files on the mail host. Run it as root after the binary is
  installed. It fails if the classifier cannot load.

Clean-host install, run as root on the mail host after Postfix is installed:

```bash
install -D -m 0644 packaging/systemd/mimefence.conf /etc/sysusers.d/mimefence.conf
systemd-sysusers /etc/sysusers.d/mimefence.conf
install -D -m 0644 packaging/systemd/mimefence-milter.tmpfiles.conf /etc/tmpfiles.d/mimefence-milter.conf
install -D -m 0644 packaging/systemd/mimefence-milter.service /etc/systemd/system/mimefence-milter.service
install -D -m 0644 packaging/logrotate/mimefence-audit /etc/logrotate.d/mimefence-audit
systemd-tmpfiles --create /etc/tmpfiles.d/mimefence-milter.conf
install -D -m 0755 mimefence /usr/local/bin/mimefence
install -D -m 0644 configs/mimefence.json /etc/mimefence/mimefence.json
systemctl daemon-reload
# After the signed-mail checks below pass:
systemctl enable --now mimefence-milter.service
```

Install the sysusers entry before the tmpfiles entry: tmpfiles needs the
`mimefence` user and the `postfix` group. Included model files must be readable
by user `mimefence` or group `postfix`.

For Postfix, attach the Milter only to the port-25 `smtpd` service, after
OpenDKIM and OpenDMARC, for example:

```
-o smtpd_milters=inet:localhost:8891,local:opendmarc/opendmarc.sock,local:mimefence/mimefence.sock
```

Set the Milter protocol and fail-open action, and make sure Postfix sends the
`{daemon_port}` macro (it is not in the default connect macros on every
Postfix version):

```
milter_protocol = 6
milter_default_action = accept
milter_connect_macros = j {daemon_name} {daemon_addr} v {daemon_port} _
```

MIMEFence uses `{daemon_port}` to detect the external port-25 service; without
it, no `X-MIMEFence-*` headers are added. `packaging/postfix/mimefence.cf`
holds these settings.

Do not change the global `smtpd_milters`. This repository does not apply the
Postfix change. Signed-mail verification through DKIM, Amavis reinjection and
Dovecot delivery must be checked on the host before enabling it.

## Pre-start check

Run this before a restart to validate the config, files and block rule IDs
without opening the Milter socket:

```bash
mimefence check --config /etc/mimefence/mimefence.json
```

It checks the socket and audit log directories, classifier model and tokenizer
files, classifier loading, and block rule IDs. Unknown or duplicate block rule
IDs are errors for this command. It prints `OK:` and exits 0 when valid, prints
each problem to stderr and exits 1 when validation fails, and exits 2 for bad
flags. `mimefence version [--json]` prints build metadata.

## Shadow-to-enforce report

Run the report on an audit log written in shadow mode to see the impact of
switching to enforce or quarantine:

```bash
mimefence report --audit-log /var/log/mimefence/audit.jsonl
# Limit to one time range:
mimefence report --audit-log /var/log/mimefence/audit.jsonl \
  --since 2026-12-01 --until 2026-12-28
# Compare it with a second time range:
mimefence report --audit-log /var/log/mimefence/audit.jsonl \
  --since 2026-12-22 --until 2026-12-28 \
  --compare-since 2026-12-15 --compare-until 2026-12-21
# Simulate proposed enforce settings:
mimefence report --audit-log /var/log/mimefence/audit.jsonl \
  --block-min-severity high --block-rules PI-001,PI-002
# Compare candidate block rule sets at medium and high:
mimefence report --audit-log /var/log/mimefence/audit.jsonl \
  --block-min-severity high --block-rules PI-001 \
  --candidate-block-rules PI-001,CLF-001 \
  --candidate-block-rules PI-002
```

It reads the given audit log and its rotated siblings in the same directory
(`name.1`, `name.2.gz`, and so on, oldest first) and lists the files it read in
`files`. Only numeric rotation suffixes are included. `--since` and `--until`
limit the report to events at or after and at or before the given time. Each
accepts an RFC3339 timestamp or a `YYYY-MM-DD` UTC date; a date covers the
whole UTC day. `--since` must not be after `--until`. All event counts and
simulation results use only the events in range. `--compare-since` and
`--compare-until` add a second report under `comparison` for the same audit
log, using the same validation and block settings. A date covers the whole UTC
day and `--compare-since` must not be after `--compare-until`. Events with a
missing or invalid `time` are left out when either flag is set. It prints JSON with
events, scanned, clean, suspicious, unavailable, malformed line count, the
number of scanned findings with an empty rule ID (`empty_rule_id_findings`), the
top rules and recipients behind suspicious mail, full rule counts over scanned
mail, and the count, min and max of each recorded raw classifier score (for
example `attack` and `harmful`), both overall and split by scan status
(`clean`, `suspicious`) in `score_ranges_by_status`. With
`--block-min-severity`, `--block-rules` or `--candidate-block-rules`, it adds
a `simulation` object. Its top-level fields use the selected threshold:
`min_severity` (`medium` by default, or the `--block-min-severity` value),
`would_block`, `would_block_rules` and, when nonzero, `unknown_severity`.
`block_rules` lists the rule filter when set. `threshold_sweep` always lists
both `medium` and `high` with the same `block_rules` filter, in that order.
Each entry has `min_severity`, `would_block`, `would_block_rules` and, when
nonzero, `unknown_severity`. The top-level counts and rules equal the sweep
entry for the selected threshold.

Repeat `--candidate-block-rules ids` to compare alternate block rule sets in
one run. Each value uses the same format as `--block-rules`; an empty value
means all rules. `candidate_block_rules` lists each set in flag order under
`block_rules`. Each set has `thresholds` for `medium` and `high`, in that
order. Each entry has `min_severity`, `would_block` and `extra_would_block`.
`would_block` counts messages the candidate set blocks. `extra_would_block`
counts messages the candidate set blocks that the selected settings (the
`--block-rules` filter, or all rules when unset) do not block at the same
threshold. Unknown or duplicate IDs in `--block-rules` or
`--candidate-block-rules` print a warning to stderr and do not stop the report,
the same way as the Milter settings.

`daily_block_trend` lists one entry per UTC day with dated suspicious events,
oldest first. Each entry has `date`, `suspicious`, `would_block` and
`rejected`. `would_block` uses the selected threshold and `--block-rules`
filter. `rejected` counts events whose audit `decision` is `reject`, so
enforce-mode blocks show next to simulated blocks. Events without a valid
`time` are left out of the daily trend.

`--config` loads classifier thresholds and trap margins for the optional
`--near-miss` and `--recent-suspicious` sections. `--near-miss` adds a
`near_miss` object with the band margins, thresholds, per-output band shares
and the messages whose attack score is in the band. `--recent-suspicious` adds
`recent_suspicious`, the newest suspicious events with redacted evidence for
false-positive review.

The simulation applies the block threshold and block rule list to each
recorded finding, the same way the Milter does. A finding with an empty rule ID
can still count in `would_block`, but adds no entry to `would_block_rules`. For
older audit lines without `finding_details`, it falls back to `max_severity`:
lines without it count as medium for a medium threshold and as
`unknown_severity` for a high threshold. It never contains message content.

## Sieve rule (quarantine mode)

Quarantine mode keeps delivery and marks suspicious mail that meets the block
threshold. The optional global Sieve rule in
`packaging/dovecot/mimefence-quarantine.sieve` moves it out of the inbox:

```sieve
require ["fileinto", "mailbox"];

if allof (
    header :is "X-MIMEFence-Version" "1",
    header :is "X-MIMEFence-Mode" "quarantine",
    header :is "X-MIMEFence-Status" "suspicious",
    header :is "X-MIMEFence-Decision" "quarantine"
) {
    fileinto :create "Quarantine";
    stop;
}
```

The rule matches only `X-MIMEFence-Decision: quarantine`. Suspicious mail below
the block threshold has `X-MIMEFence-Decision: continue` and stays in the
inbox. The rule creates the `Quarantine` mailbox on first use. The headers are
only present when Postfix grants add-header action and no sender-supplied
reserved header blocked them. Install steps are in the comments of the packaged
file.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main` and on pull requests:

- `core`: CGO-disabled build, vet and tests; a race test with CGO enabled; and
  Prometheus rule checks.
- `onnx`: installs ONNX Runtime 1.30.0 and runs the ONNX-tagged tests with the
  race detector, including the real Fortress-XS model test.
- `licences`: checks the project, the Go standard library and every Go module
  in the binary against the allowed licence list, builds the packages with
  `packaging/release/build.sh`, and checks the SBOM and `SHA256SUMS`.
- `reproducible`: builds the packages twice and checks that both builds give
  the same `SHA256SUMS`.
- `signed`: builds the packages, signs `SHA256SUMS` and checks that the
  signature and checksums verify.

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
packaging/systemd/       systemd unit, sysusers, tmpfiles and hardening
packaging/dovecot/       optional Sieve quarantine rule
testdata/                sanitized fixtures (benign, attacks, attachments)
docs/                    design, plan, integration guides
```

The inspection core must be callable without Postfix or an MTA.

## Documentation

- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Model provenance](docs/model-provenance.md)
- [Benchmark method](docs/benchmark-method.md)
- [Install and run the Milter](docs/milter.md)
- [User guide: headers, flagged mail and logs](docs/user-guide.md)
- [Milter message flow and decisions](docs/milter.md#flow)
- [Scan options and the optional classifier](docs/scan.md)
- [Move from shadow to enforce](docs/report.md)
- [All features and design principles](docs/features.md)
- [Development notes](docs/development.md)

## Monitoring

`packaging/prometheus/mimefence.rules.yml` has Prometheus alerts for a missing
scrape, shadow trap lines, trap failures, slow probes, timeout share, a
would-flag result, high process memory and a large memory step. Install it as `/etc/prometheus/mimefence.rules.yml`, add it
to `rule_files` in `prometheus.yml`, and reload Prometheus. Test it with
`promtool test rules packaging/prometheus/mimefence.rules.test.yml`.

`packaging/prometheus/mimefence-dashboard.json` is a Grafana dashboard for the
MIMEFence memory, scan rate, scan count and scan latency metrics. It expects a
Prometheus data source with uid `prometheus`. To install it with Grafana file
provisioning, run as root on the Grafana host:

```bash
sudo packaging/grafana/install.sh
```

The installer puts `packaging/grafana/mimefence.yml` at
`/etc/grafana/provisioning/dashboards/mimefence.yml` and copies the dashboard
JSON to `/var/lib/grafana/dashboards/mimefence/mimefence-dashboard.json`. The
dashboard appears in the `MIMEFence` folder. Grafana loads it within 30
seconds. To reload at once, send an authenticated
`POST /api/admin/provisioning/dashboards/reload` request to Grafana.

## Take part

Found an attack it misses, or a harmless email it flags?
[Open an issue](https://github.com/TouchFlows/mimefence/issues/new/choose). No Go
needed. See [CONTRIBUTING.md](CONTRIBUTING.md), and report security flaws
privately as described in [SECURITY.md](SECURITY.md).

## Support

- [GitHub Sponsors](https://github.com/sponsors/marktamis)
- [Buy Me a Coffee](https://buymeacoffee.com/marktamis)

## License

Apache-2.0. Model weights and datasets are separate artefacts with their own
licences and attribution.
