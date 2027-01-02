# Run MIMEFence as a Postfix Milter

How to install, configure and operate `mimefence milter`. Paths such as
`packaging/systemd/` are relative to the repository root.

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
  global mode, for example a shadow-mode test recipient while the global mode
  is `quarantine`. Mode `skip` means do not scan that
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
  warning
  at startup and on reload, and do not stop the Milter. `--block-rules` warns
  the same way.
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

## Behavior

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

## Flow

Message flow through the Milter:

```mermaid
flowchart TD
    A["Postfix port-25 smtpd connects"] --> B["Milter stages: MAIL FROM, RCPT TO, headers, body"]
    B --> C["End of message"]
    C --> D{"External inbound? (port 25, no SASL)"}
    D -- No --> N["No scan; remove uncovered forged headers if allowed; no result headers"]
    D -- Yes --> F{"All recipients mode skip?"}
    F -- Yes --> N
    F -- No --> G["Scan MIME parts, rules, optional classifier"]
    G --> H["Remove uncovered forged headers if allowed; apply DKIM-covered header rule"]
    H --> I["Decide delivery"]
    I --> J{"Decision"}
    J -- tempfail --> T["Tempfail response; no result headers"]
    J -- reject --> X["Reject response (550); no result headers"]
    J -- "continue or quarantine" --> S["Add result headers if allowed; continue response"]
    N --> R["Write audit log; reset message"]
    T --> R
    X --> R
    S --> R
```

Decision at end of message for external scanned mail:

```mermaid
flowchart TD
    A["End of external scanned message"] --> B{"Sender X-MIMEFence-* header covered by DKIM h= tag?"}
    B -- "Yes, enforce or quarantine" --> R["Reject (550); no result headers"]
    B -- No --> C{"Scan result: clean, suspicious or unavailable"}
    C --> D{"Unavailable and unavailable_action=tempfail?"}
    D -- Yes --> T["Tempfail: Postfix defers the mail; no result headers"]
    D -- No --> E{"Suspicious?"}
    E -- No --> CONT["Continue; add result headers if allowed"]
    E -- Yes --> F{"Effective mode and block threshold"}
    F -- "Shadow, or below block threshold" --> CONT
    F -- "Quarantine, threshold met" --> Q["Continue; decision quarantine; add result headers if allowed"]
    F -- "Enforce, threshold met" --> R
```

Special cases:

| Case | What the Milter does |
| --- | --- |
| Non-external mail (other port or SASL) | No scan and no result headers. Uncovered forged `X-MIMEFence-*` headers are removed when change-header is granted; a DKIM-covered header is kept |
| All recipients have mode skip | No scan and no result headers; uncovered forged headers are removed when change-header is granted; delivery continues |
| Sender `X-MIMEFence-*` header covered by DKIM h= tag | External mail in enforce or quarantine: reject. Shadow, skip or non-external mail: keep the header and add no result headers |
| Forged header and change-header not granted | No result headers added; the forged header is kept |
| Too many forged `X-MIMEFence-*` headers | No result headers added; delivery continues |
| Message over max_message_bytes | Scan skipped; status unavailable; result headers follow the unavailable rules |
| Scan timeout, error or panic | Status unavailable, never clean |
| Too many open connections | New connection closed; Postfix milter_default_action applies |

## Install from the Debian package

Releases include a `.deb` for `amd64` and `arm64`, built without the ONNX
classifier. Download it with `SHA256SUMS`, then:

```bash
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install ./mimefence_*.deb
sudo runuser -u mimefence -g postfix -- mimefence check --config /etc/mimefence/mimefence.json
sudo systemctl enable --now mimefence-milter.service
sudo mimefence health
```

The package does not start the service or change Postfix. To attach the Milter,
follow the Postfix steps under [Install notes](#install-notes). Its config uses
shadow mode, turns the classifier off and hides recipient names in the audit log.

If you installed MIMEFence by hand before, remove
`/etc/systemd/system/mimefence-milter.service` and `/usr/local/bin/mimefence`
first. Otherwise systemd keeps running the old binary. When `apt` asks about
`/etc/mimefence/mimefence.json`, keep your own version. If that config uses the
ONNX classifier, do not use this package: the service would refuse to start.

## Install notes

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
  signed-mail path. When the global mode is `quarantine` and the shadow smoke
  check must still pass, add a recipient policy for a dedicated shadow test
  recipient and send the test mail to that address. On ns3086:

  ```bash
  # /etc/mimefence/mimefence.json: milter.recipient_policies
  # {"match": "mark.tamis+mimefence-shadow@touchflows.com", "mode": "shadow"}
  sudo env \
    RECIPIENT=mark.tamis+mimefence-shadow@touchflows.com \
    MAILBOX_DIR=/mnt/disk/vmail1/touchflows.com/m/a/r/mark.tamis-2013.12.16.17.53.12/Maildir/.mimefence-shadow/new \
    MODE=shadow \
    ./docs/smoke-signed-mail.sh
  ```

  Dovecot saves the plus-addressed detail to the `mimefence-shadow` folder, so
  the shadow test mail stays out of the inbox. The global `milter.mode` stays
  `quarantine` for all other recipients.

  For the enforce-mode reject checks, including rejection of a DKIM-covered
  forged `X-MIMEFence-*` header, use an enforce test recipient. On ns3086 the
  recipient policy has mode `enforce` for
  `mark.tamis+mimefence-enforce@touchflows.com`:

  ```bash
  sudo env \
    RECIPIENT=mark.tamis+mimefence-enforce@touchflows.com \
    MAILBOX_DIR=/mnt/disk/vmail1/touchflows.com/m/a/r/mark.tamis-2013.12.16.17.53.12/Maildir/.mimefence-enforce/new \
    MODE=enforce \
    ./docs/smoke-signed-mail.sh
  ```

  The script checks that the clean message is delivered, that the
  high-severity attack message is rejected with an SMTP 5xx reply, and that a
  signed message with a DKIM-covered forged `X-MIMEFence-*` header is rejected
  and not delivered.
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
flags.

`mimefence health` connects to the Milter socket, which is mode 0660 and owned
by `mimefence:postfix`. Run it as root or as a user in the `postfix` group;
otherwise it fails with "permission denied".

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
reserved header blocked them. Install steps, the SOGo filter order and rollback
are in [SOGo and the Sieve quarantine rule](sogo.md).
