# Shadow smoke test recipient on ns3086

Date: 2027-01-01

## Decision

Production `milter.mode` stays `quarantine`. Run the required shadow smoke check
through the plus-addressed test recipient
`mark.tamis+mimefence-shadow@touchflows.com`, which has a recipient policy
`{"match": "mark.tamis+mimefence-shadow@touchflows.com", "mode": "shadow"}`.

Dovecot has `lmtp_save_to_detail_mailbox = yes` and `recipient_delimiter = +`,
so the detail saves to the `mimefence-shadow` folder. The mailbox directory is:

`/mnt/disk/vmail1/touchflows.com/m/a/r/mark.tamis-2013.12.16.17.53.12/Maildir/.mimefence-shadow/new`

## Why

- Keeps the global mode unchanged for all normal recipients.
- Test mail stays out of the inbox and in its own folder.
- Per-recipient policy was needed because the resolver used the global mode as
  a floor. Fixed so a matched rule's mode overrides the default for that
  recipient; unmatched recipients keep the default and the most restrictive
  mode still wins across recipients.

## Commands

```bash
sudo env \
  RECIPIENT=mark.tamis+mimefence-shadow@touchflows.com \
  MAILBOX_DIR=/mnt/disk/vmail1/touchflows.com/m/a/r/mark.tamis-2013.12.16.17.53.12/Maildir/.mimefence-shadow/new \
  MODE=shadow TIMEOUT=120 \
  bash /tmp/mimefence-smoke-signed-mail.sh
```

## Enforce test recipient

A second recipient policy has mode `enforce` for
`mark.tamis+mimefence-enforce@touchflows.com`, which saves to the
`mimefence-enforce` folder. Use it for `MODE=enforce`:

```bash
sudo env \
  RECIPIENT=mark.tamis+mimefence-enforce@touchflows.com \
  MAILBOX_DIR=/mnt/disk/vmail1/touchflows.com/m/a/r/mark.tamis-2013.12.16.17.53.12/Maildir/.mimefence-enforce/new \
  MODE=enforce TIMEOUT=120 \
  bash /tmp/mimefence-smoke-signed-mail.sh
```

The enforce smoke check covers clean delivery, suspicious rejection and
rejection of a DKIM-covered forged `X-MIMEFence-*` header.

Backups of the production config before the changes:
`/etc/mimefence/mimefence.json.bak-20270101-174306` and the later enforce
backup in `/etc/mimefence/`.
