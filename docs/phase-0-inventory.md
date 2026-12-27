# Phase 0 inventory: ns3086

Read-only, collected 27 Dec 2026. No packages installed, no configuration
edited, no service restarted.

## Host

- ns3086, hostname `mx1.touchflows.com`
- Ubuntu 24.04.5 LTS, 12 vCPU, 62 GB RAM, 3.6 TB root (11% used)
- Uptime 38 days, load 0.44
- No `/etc/iredmail-release` file. The stack is the iRedMail package set:
  postfix 3.8.6, amavisd-new 2.13.0, dovecot, iredapd, spamassassin, clamav,
  opendkim 2.11.0, opendmarc 1.4.2.
- Volume: mail.log (rotated daily ~23:57) has roughly 259 `status=sent`
  entries for a day; queue empty. Low volume, one or a few hundred messages a
  day.

## Mail path

```
Internet SMTP :25
  -> master.cf  smtp inet  postscreen
                smtpd pass  smtpd   (no SASL on 25; mynetworks = 127.0.0.1)
       milters on this smtpd: inet:localhost:8891 (OpenDKIM, mode v = verify only)
                              local:opendmarc/opendmarc.sock (OpenDMARC, RejectFailures true)
  -> content_filter = smtp-amavis:[127.0.0.1]:10024
  -> amavis 10024  inbound policy (default MYUSERS): SpamAssassin + ClamAV
                   enable_dkim_verification = 1, no DKIM signing
  -> amavis forward_method smtp:[127.0.0.1]:10025
  -> Postfix listener 127.0.0.1:10025  (override: smtpd_milters = empty)
  -> virtual_transport = dovecot  ->  "dovecot" unix service:
       /usr/lib/dovecot/deliver -f $sender -d $user@$domain   (Dovecot LDA)
  -> Dovecot LDA with sieve plugin -> Maildir /var/vmail
```

Other paths:

- Submission (port 587, `submission inet`): SASL enforced, content_filter
  smtp-amavis:[127.0.0.1]:10026 -> amavis ORIGINATING policy (DKIM signing on)
  -> forward_method 127.0.0.1:10025. So port 10025 carries external inbound
  mail and outbound submitted mail.
- 10027: amavis MLMMJ policy (mailing lists), forward to 127.0.0.1:10028
  (Postfix listener, inherits the global smtpd_milters).
- 10024 inbound, 10026 submission, 10027 lists, 9998 release.
- pickup/cleanup use `non_smtpd_milters = $smtpd_milters` (currently the same
  OpenDKIM + OpenDMARC list).
- iredapd listens on 127.0.0.1:7777 (policy), 7778 and 7779 (sender and
  recipient canonical maps).

## DKIM, DMARC, ARC

- Verification: OpenDKIM milter on port 25 (`Mode v`, `OversignHeaders From`,
  rsa-sha256) plus amavis DKIM verification on inbound.
- Signing: amavis for originating mail (policy banks ORIGINATING, MYNETS,
  MLMMJ) with keys in `/var/lib/dkim/`.
- DMARC: OpenDMARC milter (`RejectFailures true`, `RequiredHeaders true`).
- ARC: no ARC signer or validator configured.

## Dovecot

- Delivery is LDA (`virtual_transport = dovecot` calling
  `/usr/lib/dovecot/deliver`), not LMTP.
- Sieve is present and compiled into the LDA (`protocol lda` mail_plugins
  includes `sieve`). Per-user script `~/sieve/dovecot.sieve`, global
  `sieve_before = /var/vmail/sieve/dovecot.sieve`, managesieve listener
  enabled. `sievec` is installed.

## Amavis settings that matter

- `$inet_socket_port = [10024, 10026, 10027, 9998]`, bound to 127.0.0.1.
- `$forward_method` and `$notify_method` both `smtp:[127.0.0.1]:10025`.
- `$final_spam_destiny = D_PASS`, bad header `D_PASS`, virus `D_DISCARD`,
  banned `D_BOUNCE`. Quarantine to its MySQL database.
- `$max_servers = 6` (matches `smtp-amavis` maxproc 6, `max_use = 20`,
  `smtp_data_done_timeout = 1200`), `$max_requests = 20`.
- Local customisations live in `/etc/amavis/conf.d/50-user`.

## Existing milter order on port 25

1. `inet:localhost:8891` OpenDKIM
2. `local:opendmarc/opendmarc.sock` OpenDMARC

`milter_default_action = accept`, `milter_protocol = 6`.

## Recommendation: safest external-only integration point

Put MIMEFence as a third milter on the port 25 `smtpd` service only, after
OpenDKIM and OpenDMARC, through a per-service override in `master.cf`
(`smtpd pass` line: append `local:mimefence/mimefence.sock` to
`-o smtpd_milters=...`). Do not change the global `smtpd_milters`, because
`non_smtpd_milters` and the 10028 listener inherit it and would then scan
local and list mail.

Why this point:

- Port 25 is the only external ingress. It has no SASL and `mynetworks` is
  127.0.0.1, so every message there is external inbound. No `From:` or
  sender-header trust is needed.
- The milter runs after OpenDKIM verification and OpenDMARC evaluation, so
  added headers cannot break the verification they already did.
- Headers added there pass through amavis and reinjection to Dovecot LDA, so
  they reach the mailbox.

DKIM caveat to test in Phase 3: amavis re-verifies DKIM after reinjection
(`$enable_dkim_verification = 1`). A new `X-MIMEFence-*` header only breaks a
signature if the signer oversigned that header name. Prove with signed test
mail.

Rejected options:

- Milter on 127.0.0.1:10025 (amavis reinjection). Cleanest for header survival
  and DKIM, but 10025 also carries outbound submitted mail, so external-only
  needs a trusted marker added by amavis in `50-user`. Keep as fallback.
- Amavis policy-bank hook. More invasive: `50-user` holds local
  customisations and amavis is vendor-packaged.
- Amavis reinjection is already excluded from milters by its empty
  `smtpd_milters` override; global milter changes do not reach it.

## Proposed change list (not applied) and rollback

1. Phase 3: systemd unit and socket `var/spool/postfix/mimefence/mimefence.sock`,
   readable by postfix only.
2. Phase 3: `master.cf` port 25 `smtpd` line gets `-o smtpd_milters=inet:localhost:8891,local:opendmarc/opendmarc.sock,local:mimefence/mimefence.sock`.
3. Phase 3: `postfix reload` (no restart, no queue flush).
4. Rollback: remove the `-o` option from that line and `postfix reload`. The
   old default list is back immediately.

## Still open

- ARC: confirm none is wanted.
- Which policy bank should carry the inbound marker if option 10025 is ever
  chosen.
