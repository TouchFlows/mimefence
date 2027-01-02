# SOGo and the Sieve quarantine rule

How to install the optional quarantine Sieve rule on the mail host and how it
works with SOGo user filters. For the header contract and Milter install, see
[Run MIMEFence as a Postfix Milter](milter.md).

## Host facts

The mail host `ns3086` (`mx1.touchflows.com`) runs:

- Dovecot 2.3.21 with Pigeonhole 0.5.21.
- Delivery through the Dovecot LDA (`/usr/lib/dovecot/deliver`), not LMTP.
- A global before-script at `/var/vmail/sieve/dovecot.sieve`. The Dovecot
  setting is `sieve_before = /var/vmail/sieve/dovecot.sieve`. This script
  runs before all user scripts. On this host it also moves `X-Spam-Flag: YES`
  mail to `Junk`.
- SOGo user filters, which are saved as the user's personal Sieve script.

## Rule order with SOGo user filters

Dovecot runs the scripts in this order for each delivery:

1. The global before-script (`sieve_before`), which holds the MIMEFence
   rule.
2. The SOGo user script, which holds the user's personal filter.

When the MIMEFence rule moves a message to `Quarantine`, it uses
`fileinto :create "Quarantine"` and then `stop`. A `fileinto` cancels the
implicit keep, and `stop` ends the Sieve run for that message. The message
leaves the inbox path, so a later SOGo user filter cannot move it back to the
inbox. A SOGo user filter also cannot add a copy back to `INBOX` for the same
reason.

The rule matches only the trusted result headers:

```sieve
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

All four headers must match. Shadow and enforce mode never set
`X-MIMEFence-Mode: quarantine`. Suspicious mail below the block threshold has
`X-MIMEFence-Decision: continue` and stays in the inbox.

## Install

Run these steps as root on the mail host. Use
`packaging/dovecot/mimefence-quarantine.sieve` from the repository.

1. Back up the current global script:

   ```bash
   cp -a /var/vmail/sieve/dovecot.sieve \
       /var/vmail/sieve/dovecot.sieve.bak
   ```

2. Merge the rule into `/var/vmail/sieve/dovecot.sieve`. Keep the existing
   spam rule. Merge the `require` line so each extension is listed one time,
   for example:

   ```sieve
   require ["fileinto", "mailbox"];

   if header :is "X-Spam-Flag" "YES" {
       fileinto :create "Junk";
       stop;
   }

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

   Do not change the rule in
   `packaging/dovecot/mimefence-quarantine.sieve`. If the file on the host is
   all you have, you can put the rule text in `/var/vmail/sieve/dovecot.sieve`
   as written. Check that any other rule in the file stays in place.

3. Compile the script:

   ```bash
   sudo sievec /var/vmail/sieve/dovecot.sieve
   ```

   The command exits 0 and writes `/var/vmail/sieve/dovecot.svbin`.

4. Check owner and permissions. The Dovecot LDA user is `vmail` on this host.
   The files must be readable by `vmail`:

   ```bash
   chown vmail:vmail /var/vmail/sieve/dovecot.sieve \
       /var/vmail/sieve/dovecot.svbin
   chmod 500 /var/vmail/sieve/dovecot.sieve
   chmod 400 /var/vmail/sieve/dovecot.svbin
   ```

5. Check `/var/log/dovecot-sieve.log` after the first delivery. See
   [What to check in the log](#what-to-check-in-the-log).

No restart of Dovecot is needed. The rule works for all clients, because
SOGo, Thunderbird and Outlook all read the same Dovecot mailbox over IMAP. The
`Quarantine` folder is created on first use, so you do not create it by hand.

## Test with a SOGo user filter

Use a test mailbox. Do not enable quarantine mode on the host for all users
as part of this check.

1. In SOGo, log in as the test user and add a filter that files mail by
   subject, for example: subject contains `MIMEFence-Test` goes to `Junk`.
2. Install the quarantine rule as above.
3. Send a suspicious test message that matches the SOGo filter and meets the
   block threshold, in quarantine mode. The message must land in `Quarantine`
   and not in `Junk` or `INBOX`.
4. Send suspicious mail below the block threshold. It must stay in `INBOX`,
   and the SOGo filter may still file it.
5. Send clean mail. It must stay in `INBOX`.
6. Remove the test messages and the test SOGo filter when you finish.

## Quarantine smoke check on the host

`docs/smoke-quarantine.sh` sends three DKIM-signed test messages through port
25 in quarantine mode: clean, UNI-ZW (medium, below the block threshold) and
PI-001 high-severity attack. It checks the four trusted headers on each stored
message. With `SIEVE_QUARANTINE=1` it also checks that the clean and UNI-ZW
messages stay in `INBOX`, and that the high-severity message is in `Quarantine`
and not in `INBOX`. It removes its test messages when it exits.

Run on `ns3086` on 2 Jan 2027, with `milter.mode` `quarantine` and the global
Sieve rule installed:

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

## What to check in the log

`/var/log/dovecot-sieve.log` shows each Sieve run. A pass shows no error line
and, for quarantined mail, a line like:

```
stored mail into mailbox 'Quarantine'
```

If the log shows a compile error, a missing `require` extension, or no
`stored mail into mailbox` line for mail that has
`X-MIMEFence-Decision: quarantine`, the rule is not active. Check that
`sieve_before` points at `/var/vmail/sieve/dovecot.sieve`, that the script is
compiled, and that `vmail` can read it.

## Rollback

1. Restore the backup, or remove the MIMEFence rule from the global script:

   ```bash
   cp -a /var/vmail/sieve/dovecot.sieve.bak /var/vmail/sieve/dovecot.sieve
   ```

2. Compile again:

   ```bash
   sudo sievec /var/vmail/sieve/dovecot.sieve
   ```

3. Keep the `Quarantine` folder and its messages. Clear it by hand when you
   are sure no user needs the messages.

If you changed the Milter mode for the test, set it back and restart
`mimefence-milter.service`.
