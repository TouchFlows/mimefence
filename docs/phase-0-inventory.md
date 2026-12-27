# Phase 0 inventory: ns3086

Read-only, collected 27 Dec 2026. No packages installed, no configuration
edited, no service restarted.

## Host and versions

- ns3086, hostname `mx1.touchflows.com` — confirmed as the target iRedMail host.
- Ubuntu 24.04.5 LTS, 12 vCPU, 62 GB RAM, 3.6 TB root (353 GB used, 11%).
  `/mnt/disk/vmail1` uses 98 GB. No GPU.
- Uptime 38 days, load 0.44 at check time.
- No `/etc/iredmail-release` file, so the exact iRedMail release cannot be
  confirmed. Installed iRedMail-family stack: iRedAdmin 2.8.1
  (`/opt/www/iRedAdmin-2.8.1`), iRedAPD 6.1, SOGo 5.12.11, Postfix 3.8.6,
  amavisd-new 2.13.0, Dovecot 2.3.21 (Pigeonhole 0.5.21), OpenDKIM 2.11.0,
  OpenDMARC 1.4.2, MariaDB 12.3.4.
- Local customisations: `/etc/amavis/conf.d/50-user` (DKIM keys in
  `/var/lib/dkim/`, `$max_servers = 6`, `$max_requests = 20`, spam `D_PASS`,
  SQL quarantine), Postfix MySQL lookup maps, and an Amavis MLMMJ reinjection
  to port 10028. `/etc/postfix/header_checks` and `body_checks.pcre` are
  configured but empty (0 lines).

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
  -> Dovecot LDA with sieve plugin -> Maildir /var/vmail (symlink to /mnt/disk/vmail1)
```

Postfix 3.8.6, master.cf / `postconf -P` overrides:

- `submission inet` (587): `content_filter=smtp-amavis:[127.0.0.1]:10026`,
  SASL enforced, TLS required.
- `127.0.0.1:10025 inet`: `content_filter=` empty, `smtpd_milters=` empty,
  `receive_override_options=no_header_body_checks,no_unknown_recipient_checks,no_address_mappings`.
- `127.0.0.1:10028 inet`: `content_filter=` empty,
  `receive_override_options=no_header_body_checks,no_unknown_recipient_checks`;
  no `smtpd_milters` override, so it inherits the global milter list.
- Inbound port 25 has no per-service override; it uses the global list.

Other paths:

- Submission (port 587): content_filter 10026 -> amavis ORIGINATING policy
  (DKIM signing on) -> forward_method 127.0.0.1:10025. **Port 10025 carries
  both external inbound mail and outbound submitted mail.**
- 10027: amavis MLMMJ policy (mailing lists), forward to 127.0.0.1:10028.
- 10024 inbound, 10026 submission, 10027 lists, 9998 quarantine release.
- pickup/cleanup use `non_smtpd_milters = $smtpd_milters` (currently the same
  OpenDKIM + OpenDMARC list).
- iredapd listens on 127.0.0.1:7777 (policy), 7778 and 7779 (sender and
  recipient canonical maps). Dovecot quota-status listens on 127.0.0.1:12340.

## DKIM, DMARC, ARC and consequences for MIMEFence

- Verification: OpenDKIM milter on port 25 (`Mode v`, `OversignHeaders From`,
  rsa-sha256) plus amavis DKIM verification on inbound.
- Signing: amavis for originating mail (policy banks ORIGINATING, MYNETS,
  MLMMJ) with keys in `/var/lib/dkim/`.
- DMARC: OpenDMARC milter (`RejectFailures true`, `RequiredHeaders true`).
- ARC: no ARC signer or validator configured. Amavis ARC is not enabled and
  OpenDMARC does not seal ARC.
- Consequences: MIMEFence must only add an unsigned `X-MIMEFence-*` header
  and must never rewrite signed headers or body. A new header does not break
  DKIM unless the signer oversigned that header name. Amavis re-verifies DKIM
  after reinjection (`$enable_dkim_verification = 1`), so prove this with
  signed test mail in Phase 3. MIMEFence must not add, remove or change
  `ARC-*` headers; if ARC sealing is wanted later, it is a separate decision.

## Dovecot

- Dovecot 2.3.21, Pigeonhole 0.5.21.
- Delivery is LDA (`virtual_transport = dovecot` calling
  `/usr/lib/dovecot/deliver`), not LMTP, even though an LMTP listener exists.
- Sieve is present and compiled into the LDA (`protocol lda` mail_plugins
  includes `sieve`). Per-user script `~/sieve/dovecot.sieve`, global
  `sieve_before = /var/vmail/sieve/dovecot.sieve` (currently only moves
  `X-Spam-Flag: YES` to `Junk`), managesieve listener enabled on 4190.
  `sievec` is installed. Log `/var/log/dovecot-sieve.log` is active.

## Amavis settings that matter

- Version amavis-2.13.0 (20230106).
- `$inet_socket_port = [10024, 10026, 10027, 9998]`, bound to 127.0.0.1.
- Policy banks: `ORIGINATING` (port 10026, final interface policy),
  `MYNETS`, `VIRUSONLY`, `MLMMJ` (port 10027, forwards to port 10028), and
  `AM.PDP-INET` (port 9998 release). Inbound 10024 uses the default
  `MYUSERS` policy.
- `$forward_method` and `$notify_method` both `smtp:[127.0.0.1]:10025`.
- `$final_spam_destiny = D_PASS`, bad header `D_PASS`, virus `D_DISCARD`,
  banned `D_BOUNCE`. Quarantine to its MySQL database.
- `$max_servers = 6` (matches `smtp-amavis` maxproc 6, `max_use = 20`,
  `smtp_data_done_timeout = 1200`), `$max_requests = 20`.
- Local customisations live in `/etc/amavis/conf.d/50-user`.

## Mail volume, limits and concurrency

- Volume: 21,927 `status=sent` entries from 29 Nov to 27 Dec 2026 in
  `/var/log/mail.log*`. Daily volume is 61–1,379 messages, typically
  400–1,100. Peak day: 1,379 (8 Dec). Peak hour: 196 (1 Dec 16:00). The 259
  entries in the current `mail.log` are only a partial day (27 Dec
  00:00–09:08), not a full day.
- Queue was empty at check time. Active smtpd processes at snapshot: 2.
  Amavis children: 6.
- Postfix size limits: `message_size_limit = 0` and
  `mailbox_size_limit = 0` (both unlimited). Largest logged message:
  27,155,981 bytes (~27 MB).
- Process limits: `default_process_limit = 100`,
  `smtpd_client_connection_count_limit = 50`, client rate limit 0;
  smtp-amavis maxproc 6 / max_use 20 / data-done timeout 1200 s; Amavis
  `$max_servers = 6`, `$max_requests = 20`.
- Peak concurrency was **not directly measured** in this read-only pass;
  the usable peak is 196 messages/hour. Measure real peak concurrency before
  sizing Phase 3/4.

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
  sender-header trust is needed. Strip or replace any sender-supplied
  `X-MIMEFence-*` header at ingress.
- The milter runs after OpenDKIM verification and OpenDMARC evaluation, so
  added headers cannot break the verification they already did.
- Headers added there pass through amavis and reinjection to Dovecot LDA, so
  they reach the mailbox.
- `milter_default_action = accept` keeps delivery fail-open. Deploy shadow
  mode only; never let a scanner outage become a mail outage.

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

## Open items settled (27 Dec 2026)

- ARC: no ARC signer or validator is wanted in Phase 3. MIMEFence never adds,
  removes or changes `ARC-*` headers; revisit only as a separate decision.
- Policy bank for fallback 10025: not applicable while the port 25 milter is
  used. If that fallback is chosen later, add a trusted inbound marker in
  `50-user` and decide then.
- Exact iRedMail release: stays unknown (no `/etc/iredmail-release`). Use the
  component versions listed above as the baseline; this does not block.
- Peak concurrency: still not directly measured. Start Phase 3 with the
  default limits (2 classifier workers, 2 s per chunk, 30 s per scan) and
  fail-open delivery. Measure real concurrency during Phase 4 shadow observation.
- Fortress-Base on ns3086: not evaluated before Phase 3. Phase 3 uses
  Fortress-XS v1 (the default config); evaluate Fortress-Base during Phase 4
  tuning if the false-positive and false-negative review calls for it.
