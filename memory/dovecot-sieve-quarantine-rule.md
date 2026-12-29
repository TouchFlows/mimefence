# Dovecot Sieve quarantine rule packaging

Date: 2026-12-29

## Decision

Package the optional quarantine rule as
`packaging/dovecot/mimefence-quarantine.sieve`.

## Rule

Match `allof` on four exact trusted headers: `X-MIMEFence-Version: 1`,
`X-MIMEFence-Mode: quarantine`, `X-MIMEFence-Status: suspicious`,
`X-MIMEFence-Decision: quarantine`. Then `fileinto :create "Quarantine"; stop;`.

## Why

- Exact match on all four headers prevents a shadow-mode message or a partial
  set of headers from matching.
- `:create` avoids a manual mailbox setup step on the host.
- One file with install comments fits the other `packaging/` files.

## Tests

The repo has no Sieve test harness. The rule compiles cleanly in a temporary
Ubuntu 24.04 `dovecot-sieve` Docker container (exit 0).

On 2026-12-29 it was installed on ns3086. The original spam rule and the
MIMEFence rule were merged into `/var/vmail/sieve/dovecot.sieve` (vmail-owned,
mode 500) and compiled with `sudo sievec /var/vmail/sieve/dovecot.sieve`
(exit 0, dovecot.svbin mode 400). The Milter was switched to quarantine mode
for the check, then restored to shadow mode and restarted (active).

Smoke command on ns3086 (as root):
`RECIPIENT=mark.tamis@touchflows.com MAILBOX_DIR=/mnt/disk/vmail1/touchflows.com/m/a/r/mark.tamis-2013.12.16.17.53.12/Maildir/new MODE=quarantine SIEVE_QUARANTINE=1 TIMEOUT=120 bash /tmp/smoke-signed-mail.sh`
Exit 0 with 2 OpenDKIM log warnings. Clean mail stayed in INBOX; suspicious
mail was filed to `Quarantine` and logged `stored mail into mailbox
'Quarantine'`. The test messages remain in that mailbox.

Backup for rollback: `/home/touchflows/mimefence-quarantine-test-backup/`
(old dovecot.sieve, dovecot.svbin and mimefence.json).

The smoke script `docs/smoke-signed-mail.sh` checks Sieve filing when
`SIEVE_QUARANTINE=1`: suspicious mail must be in `.Quarantine`, clean mail
must stay in the inbox. `bash -n` passes.
