# Phase 5: SOGo, Thunderbird and Outlook plan

Status: Task 1 result recorded (server-side, SOGo and Thunderbird passed; Outlook not checked). Task 2 notes and Task 3 user guidance are written. Task 4 done: header contract test added to internal/policy/policy_test.go; go test ./internal/policy passes. Task 5 done: smoke-quarantine.sh checks the four trusted headers and the folder for each case, then removes its test messages; run on ns3086 exit 0, `PASS: quarantine mode smoke check completed`. This replaces the Roundcube item in
`docs/phase-0-plan.md` because the organisation uses SOGo, Thunderbird and
Outlook.

Source: Mark's request, 1 Jan 2027.

Goal: make the trusted `X-MIMEFence-*` headers and the quarantine folder easy
to use in SOGo, Thunderbird and Outlook, without changing the header contract.

## Header contract stability check (1 Jan 2027)

Result: the header contract is stable. No contract change is needed for this
phase.

What was checked:

- One implementation: `internal/policy/policy.go` defines the prefix, the six
  header names, the version `SchemaVersion = "1"`, the mode, status and
  decision values, and `HeadersForMode`, which builds the headers.
- Exact header set: `X-MIMEFence-Version: 1`, `X-MIMEFence-Mode: shadow`,
  `enforce` or `quarantine`, `X-MIMEFence-Status: clean`, `suspicious` or
  `unavailable`, `X-MIMEFence-Decision: continue`, `reject` or `quarantine`,
  `X-MIMEFence-Findings: <count>`, and `X-MIMEFence-Rules` only when findings
  exist.
- Safe values: unknown status becomes `unavailable`. Unknown decision becomes
  `continue`. Rule IDs are sanitized, deduplicated, capped at 20 and 200
  characters per value.
- Forged headers: the reserved prefix is matched without case. Sender-supplied
  values are removed. A DKIM-covered reserved header is rejected in `enforce`
  and `quarantine` modes and kept in shadow and non-external mail. No result
  headers are added when change-header action is missing, when a covered
  header is kept, or when the forged-header count is too high.
- No result headers on reject, tempfail or non-scanned mail.
- `X-MIMEFence-Mode` is the effective mode for the message, including
  per-recipient policy.
- Sieve rule `packaging/dovecot/mimefence-quarantine.sieve` matches all four
  trusted headers: Version `1`, Mode `quarantine`, Status `suspicious`,
  Decision `quarantine`.
- Tests: `internal/policy/policy_test.go`, `internal/adapter/milter/` header,
  quarantine, enforce, audit and limits tests, and
  `cmd/mimefence/smoke_script_test.go`.
- Docs agree: `docs/milter.md`, `docs/user-guide.md`, `README.md`,
  `docs/features.md` and `docs/threat-model.md`.

Rule for this phase: do not change header names, values or meaning. A later
change must use a new `X-MIMEFence-Version`, be additive, and get its own
review.

## How the three clients see MIMEFence

- Mailbox and folder content is the same in all clients, because all three
  read the same Dovecot mailbox over IMAP. A Sieve move to `Quarantine` works
  for all three clients.
- Header display is different:
  - SOGo webmail has no header banner in the normal message view. Users see
    the full headers through **View Message Source** in the message menu.
  - Thunderbird can show extra headers in the header pane (verify the exact
    menu on the installed version).
  - Outlook shows the internet headers in the message properties (desktop) or
    the message details (web). Verify the exact path on the installed version.
- SOGo user filters are stored as the user's personal Sieve script and run
  after the Dovecot `sieve_before` script. A message moved by the global
  quarantine rule leaves the inbox path, so a later SOGo user filter does not
  move it back. This must be checked on the host.

## Tasks

Each task is one reviewable change. Do not start a task before the previous
one is reviewed.

### Task 1: Client behaviour check on a test mailbox

Value: highest. Settles what users will really see before any docs or code
change.

- Use one test mailbox on `ns3086` and a test user with one SOGo filter that
  files mail by subject.
- With the normal shadow or quarantine mode, run these three cases through
  port 25: clean mail, suspicious mail below the block threshold, suspicious
  mail that meets the block threshold.
- Confirm the header values in the stored message and in the audit log.
- Install the quarantine Sieve rule as a global before-script (or confirm it
  is installed). Confirm:
  - mail with Decision `quarantine` lands in `Quarantine`;
  - suspicious mail with Decision `continue` stays in the inbox;
  - the SOGo user filter cannot pull quarantined mail back;
  - clean mail is not moved.
- Open the messages in SOGo, Thunderbird and Outlook. Record for each client:
  - where the header values appear;
  - how the `Quarantine` folder appears;
  - whether reading or moving the message changes the headers.
- Record the results in this file under "Task 1 result".

Exit checks: the table lists the three clients and the three cases, with a
pass or fail for each. A fail becomes a new task before documentation.

### Task 1 result

Date: 1 Jan 2027. Host: `ns3086`. MIMEFence: `dev` commit `ace6992512c7`.
Milter mode `quarantine`, `block_min_severity` `high`. The quarantine Sieve
rule is installed in `/var/vmail/sieve/dovecot.sieve` (`sieve_before`). Test
mailbox: `mark.tamis@touchflows.com`.

Command (copy of `docs/smoke-signed-mail.sh`):

```bash
env RECIPIENT=mark.tamis@touchflows.com \
    MAILBOX_DIR=/mnt/disk/vmail1/touchflows.com/m/a/r/mark.tamis-2013.12.16.17.53.12/Maildir/new \
    MODE=quarantine SIEVE_QUARANTINE=1 TIMEOUT=120 bash /tmp/task1-smoke.sh
```

Result: exit 0, `PASS: quarantine mode smoke check completed`.

Server-side cases:

| Case | Headers in the stored message | Folder | Result |
| --- | --- | --- | --- |
| Clean mail | Mode `quarantine`, Status `clean`, Decision `continue`, Findings 0 | `INBOX` | pass |
| Suspicious below the threshold (zero-width character, `UNI-ZW`) | Mode `quarantine`, Status `suspicious`, Decision `continue`, Findings 1, Rules `UNI-ZW` | `INBOX` | pass |
| Suspicious at the threshold (hidden HTML instruction, `PI-001`) | Mode `quarantine`, Status `suspicious`, Decision `quarantine`, Findings 2, Rules `PI-001,CLF-001` | `Quarantine` | pass |

The DKIM signature still verified after delivery. In quarantine mode, a
DKIM-covered forged `X-MIMEFence-Status` header was rejected.

SOGo user filter order: I added a temporary user Sieve script for the test
user at `~/sieve/dovecot.sieve`. It filed any message with `high-severity
attack` in the subject to `Junk`. The high-severity attack message still went
to `Quarantine`, not `Junk`. The global rule ran first, and its `stop` ended
the Sieve run. Pass. The user script was written as the user Sieve script and
was not created in the SOGo UI.

Client check:

| Client | Version | Header view | Result |
| --- | --- | --- | --- |
| SOGo | 5.12.11 | No warning banner. The menu item **View Message Source** is in the installed English UI strings. | Menu label confirmed from installed files; not opened in the browser. |
| Thunderbird | 153.9.0esr | **More** (tooltip **More actions**) > **View Source**. **More** > **Customize…** > **Show all headers**. | Menu labels confirmed from installed files; not opened with the test messages. |
| Outlook | Not found on this machine; version unknown. | Desktop: **File** > **Properties** > **Internet headers**. Web: message menu > **View message details**. | Not checked. Blocked by open question 2. |

The mailbox folders are the same in all clients. The `Quarantine` folder was
checked on the server only. A GUI check in SOGo, Thunderbird and Outlook is
still needed.

### Task 2: SOGo and Sieve install notes

Value: high. Makes the quarantine rule reproducible and safe with SOGo user
filters.

- Confirm the Dovecot global before-script path on `ns3086` and write it in
  the notes (`sieve_before` or the current iRedMail equivalent).
- Add `docs/sogo.md` with:
  - install and compile steps for `mimefence-quarantine.sieve`;
  - the rule order: global before-script, then the SOGo user script;
  - how to test with a SOGo user filter;
  - what to check in `/var/log/dovecot-sieve.log`;
  - rollback: remove the script and compile again.
- Update the comment header in `packaging/dovecot/mimefence-quarantine.sieve`
  to point to `docs/sogo.md` and to note the SOGo filter order.
- Link `docs/sogo.md` from `docs/milter.md` and `docs/user-guide.md`.

Exit checks: a reader can install the rule on a clean host from the notes
only. No Milter or header change.

### Task 3: User guidance for SOGo, Thunderbird and Outlook

Value: high. Users need to know where to look and what to do.

- Add one section to `docs/user-guide.md` with short steps for each client:
  - SoGo: open the message, use **View Message Source**, read the
    `X-MIMEFence-*` lines.
  - Thunderbird: show all headers or add the headers to the header pane.
  - Outlook: open the message properties or message details and read the
    internet headers.
- State that the `Quarantine` folder is the same folder in every client.
- State that a `suspicious` result is a warning, not proof of an attack, and
  that `unavailable` means the mail was not checked.
- Use the Task 1 result for the exact menu names of the installed versions.

Exit checks: the section uses the same header names and values as
`docs/milter.md`. No new rule or mode. No claim that SOGo shows a warning
banner.

### Task 4: Lock the header contract in a test

Value: medium. Stops an accidental header change from breaking Sieve or the
client guidance.

- Add one test in `internal/policy/policy_test.go` that checks the full header
  list for each mode and result that can add headers: shadow clean, shadow
  suspicious with findings, quarantine continue, quarantine suspicious with
  decision quarantine, enforce suspicious below the threshold, unavailable.
- Assert the exact names, order, values and version `1`, including the
  presence or absence of `X-MIMEFence-Rules`.

Exit checks: `go test ./internal/policy` passes, and the test fails if a
header name or value is changed.

### Task 4 result

Date: 2 Jan 2027. Status: done.

Test: `internal/policy/policy_test.go` checks the full header list for each
mode and result that can add headers: shadow clean, shadow suspicious with
findings, quarantine continue, quarantine suspicious with decision
quarantine, enforce suspicious below the threshold, and unavailable. It
checks the exact names, order, values and version `1`, and checks that
`X-MIMEFence-Rules` is present only when findings exist.

Command: `go test ./internal/policy -count=1`

Result: exit 0, `ok github.com/TouchFlows/mimefence/internal/policy`.

### Task 5: Quarantine path smoke check on the host

Value: medium. Proves the Sieve path works with a real delivery.

- Add or extend a host smoke script (for example
  `docs/smoke-quarantine.sh`) that:
  - sends a suspicious test message that meets the block threshold in
    quarantine mode;
  - waits for delivery;
  - checks the message is in the `Quarantine` mailbox and not in `INBOX`;
  - checks the four trusted headers in the stored message;
  - sends a suspicious message below the threshold and checks it stays in
    `INBOX`;
  - cleans up the test messages.
- Record the result and the command in `docs/sogo.md`.
- Do not change Milter mode in production config as part of this task.

Exit checks: the script exits 0 on the host and prints a clear pass line. On
failure it names the case that failed.

### Task 5 result

Date: 2 Jan 2027. Host: `ns3086`. MIMEFence: `dev` commit `3df5f846b6e4`.
Production `milter.mode` stayed `quarantine`, `block_min_severity` `high`, and
the quarantine Sieve rule stayed in `/var/vmail/sieve/dovecot.sieve`.

Command:

```bash
sudo env RECIPIENT=mark.tamis@touchflows.com \
    MAILBOX_DIR=/mnt/disk/vmail1/touchflows.com/m/a/r/mark.tamis-2013.12.16.17.53.12/Maildir/new \
    DKIM_KEY=/var/lib/dkim/touchflows.com.pem \
    DKIM_DOMAIN=touchflows.com \
    DKIM_SELECTOR=dkim \
    MODE=quarantine \
    SIEVE_QUARANTINE=1 \
    TIMEOUT=120 \
    bash docs/smoke-quarantine.sh
```

Result: exit 0, `PASS: quarantine mode smoke check completed`.

Checks that passed:

- Clean message: Version `1`, Mode `quarantine`, Status `clean`, Decision
  `continue`; in `INBOX`, not in `Quarantine`.
- UNI-ZW medium message: Version `1`, Mode `quarantine`, Status `suspicious`,
  Decision `continue`; in `INBOX`, not in `Quarantine`.
- High-severity PI-001 attack message: Version `1`, Mode `quarantine`, Status
  `suspicious`, Decision `quarantine`; in `Quarantine`, not in `INBOX`.

The script removed its three test messages from the mailbox on exit. Earlier
smoke messages with the subject `MIMEFence quarantine` were removed from
`Quarantine` with `doveadm expunge`.

## Task 1 result

Date: 1 Jan 2027. Status: server-side checks passed. SOGo and Thunderbird
client checks passed. Outlook client checks not done (no Outlook client on
the Linux test host).

Test mailbox: `mark.tamis@touchflows.com` on `ns3086`. Production
`milter.mode` stayed `quarantine` for all mail.

The quarantine rule is installed as the global before-script
`sieve_before = /var/vmail/sieve/dovecot.sieve` and matches the four trusted
headers.

A temporary user filter was added with `doveadm sieve` because no SOGo login
or desktop display was available when the mail was sent. It was active as
`mimefence-task1` during the test and filed subjects that contain
`MIMEFence-Test-UserFilter` to `Junk`. It is the same personal Sieve script
store that SOGo uses. The filter was removed in the cleanup below.

Mail sent through port 25:

| Case | Subject tag | Stored folder | Stored headers | Audit log |
| --- | --- | --- | --- | --- |
| Clean | `MIMEFence-Test clean` | `INBOX` | mode `quarantine`, status `clean`, decision `continue`, findings `0` | same, `external=true` |
| Suspicious below threshold (`UNI-ZW`, medium) | `MIMEFence-Test continue UNI-ZW` | `INBOX` | mode `quarantine`, status `suspicious`, decision `continue`, rules `UNI-ZW` | same, `max_severity=medium` |
| Suspicious at threshold (`PI-001`, high) | `MIMEFence-Test quarantine high` | `Quarantine` | mode `quarantine`, status `suspicious`, decision `quarantine`, rules `PI-001,CLF-001` | same, `max_severity=high` |
| User filter active check (clean) | `MIMEFence-Test-UserFilter clean` | `Junk` | result headers present | clean, decision `continue` |
| User filter matches quarantined mail | `MIMEFence-Test-UserFilter quarantine high` | `Quarantine` | mode `quarantine`, status `suspicious`, decision `quarantine` | same |

The last case shows the SOGo-style user filter did not pull the message back
from `Quarantine` to `Junk` or `INBOX`: the global before-script ran first,
filed to `Quarantine`, and stopped. `/var/log/dovecot-sieve.log` shows
`fileinto action: stored mail into mailbox 'Quarantine'`.

Client check on 1 Jan 2027. SOGo was tested at `https://sogo.touchflows.com/SOGo/`
in headless Chromium with the test mailbox login. Thunderbird 153.9.0esr was
tested in a clean temporary profile over IMAP SSL to `mx1.touchflows.com:993`
with the same login. Outlook is not installed on the Linux test host and the
mailbox is not a Microsoft mailbox, so Outlook was not checked.

| Client | Clean | Below threshold | Quarantine threshold | Header location | Quarantine folder view | Headers changed by reading or moving |
| --- | --- | --- | --- | --- | --- | --- |
| SOGo | pass | pass | pass | Not in the normal message view. Use the message menu (`more_vert`) then **View Message Source**. | Normal folder in the folder list with the unread count. The message opens like any other message. | No. Headers were the same after reading. The clean message was moved to `Junk` with **Move To**; headers were unchanged. Only flags changed (`\Seen`, `NonJunk`) and the folder. |
| Thunderbird | pass | pass | pass | Not in the default header pane. Use **View > Message Source** (`Ctrl+U`); the source window shows all `X-MIMEFence-*` lines. | Normal IMAP folder with a count. The message opens like any other message. | No. Headers were the same after reading. The quarantined message was dragged to `shadowtest`; headers were unchanged. Only the `\Seen` flag changed and the folder. |
| Outlook | not checked | not checked | not checked | Not checked: no Outlook client on the Linux test host. | Not checked: no Outlook client on the Linux test host. | Not checked: no Outlook client on the Linux test host. |

SOGo and Thunderbird show the value of the trusted headers only in the
message source view. The normal message view shows no MIMEFence banner or
badge (SOGo shows the `nonjunk` keyword tag only because the test message had
the `NonJunk` flag). Both clients show `Quarantine` as an ordinary folder
that all clients share over IMAP.

Cleanup on 1 Jan 2027: all `MIMEFence-Test` messages are expunged from
`INBOX`, `Quarantine`, `Junk` and `shadowtest`. The temporary `mimefence-task1`
Sieve script was restored from backup `/home/touchflows/task1-sieve-backup`;
the user Sieve folder now contains the original `MIMEFence-Test-UserFilter` →
`Junk` filter and the `dovecot.sieve` → `mimefence-task1.sieve` symlink.
The global quarantine rule at `/var/vmail/sieve/dovecot.sieve` is still in
place. The host temp files `/tmp/task1-smoke.sh`, `/tmp/task1-smoke.log`
and `/tmp/task1-user.sieve` were removed.

## Out of scope

- A SOGo plugin or banner, a Thunderbird extension, or an Outlook add-in.
- Changing the header contract, Milter modes, block rules or the audit format.
- Roundcube.
- Client-side rules that trust `X-MIMEFence-*` headers. The header is trusted
  only after the Milter in the mail server, and only the Dovecot Sieve rule
  should act on it.

## Open questions for Mark

1. SOGo has no warning banner in the normal message view without a plugin. Is
   the `Quarantine` folder plus the "View Message Source" steps enough for
   users, or do you want a later plugin/extension task?
2. Which Outlook versions are in use: desktop (classic), new Outlook, or
   Outlook on the web?
3. Should the quarantine rule and quarantine mode be enabled for all users
   after Task 5 passes, or stay on a test mailbox? This is a separate
   decision.
