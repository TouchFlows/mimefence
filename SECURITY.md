# Security policy

## Report a vulnerability

Email **security@touchflows.com**. Please do not open a public issue, pull
request or discussion for a security flaw.

Include what you can of:

- the MIMEFence commit or version, and how it runs (CLI or Milter, and the mode:
  `shadow`, `enforce` or `quarantine`)
- your MTA and operating system
- steps to reproduce, or a proof of concept
- the impact you expect

Put sample emails in an attached `.zip` file and remove real personal data, mail
addresses and credentials first. You can write in English or French.

## What happens next

- We aim to confirm receipt within 3 working days.
- We aim to send a first assessment within 10 working days.
- We agree a publication date with you, normally once a fix is available and
  within 90 days of your report.
- We credit you in the fix notes unless you prefer to stay anonymous.

There is no paid bounty programme.

## Release signing

Release archives and Debian packages are signed with OpenPGP. The public key is
in `KEYS` at the repository root. Its fingerprint is
`7DDA 4726 E566 D58B AED7  7CB6 5654 8D6C E1F3 E2CC`. Verify a downloaded
release with `packaging/release/verify-release.sh`.

## Supported versions

Security fixes go to the `main` branch. Please check that the problem is still
there before you report it.

## What counts as a vulnerability

Report these privately:

- a crash, hang or resource exhaustion caused by a crafted email or attachment
- code execution, or file access outside the intended paths
- forged `X-MIMEFence-*` headers that MIMEFence should have removed or rejected
- message content or recipients leaking into logs or metrics against the
  configured settings
- a failed scan reported as `clean` instead of `unavailable`
- a way to disable scanning or policy for other messages

## What to report publicly instead

Detection is probabilistic, so missed attacks and false alarms are expected.
They are not vulnerabilities. Open a
[GitHub issue](https://github.com/TouchFlows/mimefence/issues) with a synthetic
or cleaned sample, or add a test case as described in
[CONTRIBUTING.md](CONTRIBUTING.md).

If a bypass also works against a named AI product, report it to that vendor first
and leave the product details out of the public issue.

Defects in the optional Fortress-XS model itself belong with its
[upstream project](https://huggingface.co/gantrly/fortress-xs).

## Testing rules

Test only on systems and mailboxes you own or have permission to use. Do not send
test attacks to TouchFlows' mail servers or to other people. Samples attached to
a report are fine.
