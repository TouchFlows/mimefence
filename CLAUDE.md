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
3. `mimefence health` exits 0.
4. The signed-mail smoke test passes in shadow mode:

   ```bash
   env RECIPIENT=<test-mailbox> \
       MAILBOX_DIR=<maildir new directory> \
       MODE=shadow \
       ./docs/smoke-signed-mail.sh
   ```

   It exits 0 and ends with `PASS: shadow mode smoke check completed`, or
   `PASS with N warning(s): ...` when each warning is explained.

Report each command's exit status and output. If any check fails, report the
failure; do not call the deploy verified.
