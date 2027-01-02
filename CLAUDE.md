# MIMEFence repo rules

## Deploy trigger

A push or merge to `main` starts the Touchflows deploy for project
`mimefence`. A pushed `v*` tag runs `.github/workflows/release.yml` and creates
a draft GitHub release; a maintainer publishes that draft by hand. Do not
merge, push to `main`, tag or publish a release unless asked.

## Post-publish smoke check

Run this on the mail host `ns3086` (`mx1.touchflows.com`) as root after a
deploy. A pass needs all of these:

1. `mimefence version` exits 0 and shows the deployed version or merge commit.
2. `systemctl is-active mimefence-milter.service` prints `active`.
3. `mimefence health` exits 0. The socket is mode 0660 owned by
   `mimefence:postfix`, so run this as root or as a user in the `postfix`
   group.
4. The signed-mail smoke test passes in shadow mode:

   ```bash
   env RECIPIENT=<test-mailbox> \
       MAILBOX_DIR=<maildir new directory> \
       MODE=shadow \
       ./docs/smoke-signed-mail.sh
   ```

   It exits 0 and ends with `PASS: shadow mode smoke check completed`, or
   `PASS with N warning(s): ...` when each warning is explained.

   When production runs in `quarantine` mode, keep `milter.mode` as
   `quarantine` and run the shadow check through the shadow test recipient
   `mark.tamis+mimefence-shadow@touchflows.com`. Its
   `MAILBOX_DIR` is
   `/mnt/disk/vmail1/touchflows.com/m/a/r/mark.tamis-2013.12.16.17.53.12/Maildir/.mimefence-shadow/new`.
   That recipient has a `recipient_policies` rule with mode `shadow`.

   For the enforce-mode reject checks, including the DKIM-covered forged
   header rejection, use the enforce test recipient
   `mark.tamis+mimefence-enforce@touchflows.com` with
   `MAILBOX_DIR`
   `/mnt/disk/vmail1/touchflows.com/m/a/r/mark.tamis-2013.12.16.17.53.12/Maildir/.mimefence-enforce/new`
   and `MODE=enforce`. Its `recipient_policies` rule has mode `enforce`.

Report each command's exit status and output. If any check fails, report the
failure; do not call the deploy verified.
