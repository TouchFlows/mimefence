# User guide

What `X-MIMEFence-*` headers mean, what to do with flagged mail, and what
MIMEFence records about a message. For install and configuration details, see
[Run MIMEFence as a Postfix Milter](milter.md).

## What MIMEFence checks

MIMEFence scans incoming external mail for prompt-injection content: hidden or
visible instructions meant to manipulate an AI assistant that later reads the
message or its attachments. It is one independent signal. It does not replace
spam, phishing, malware, SPF, DKIM, DMARC or reputation filtering.

A `suspicious` result is a warning, not a block and not proof of an attack.
Detection is probabilistic, so a flagged message can be a false alarm.

## What the headers mean

Scanned mail can get these headers. They are added only for external inbound
mail that Postfix sends to the Milter, and only when Postfix grants the header
actions. Mail can arrive with no MIMEFence headers in some cases, for example
non-external mail or a connection limit.

- `X-MIMEFence-Version: 1` — the header contract version.
- `X-MIMEFence-Mode: shadow`, `enforce` or `quarantine` — the Milter mode that
  handled the message.
- `X-MIMEFence-Status: clean`, `suspicious` or `unavailable` — the scan result.
  `unavailable` means the scan could not complete (for example a timeout,
  parser error or an over-limit message). It is never reported as `clean`.
- `X-MIMEFence-Decision: continue`, `reject` or `quarantine` — what the Milter
  did. `continue` means delivery continued, including suspicious mail below the
  configured block threshold. `reject` means enforce mode rejected the mail
  (Milter reject, 550). `quarantine` means the mail was tagged for the optional
  Sieve rule, so it can move to the `Quarantine` folder.
- `X-MIMEFence-Findings: <count>` — the number of findings.
- `X-MIMEFence-Rules: <comma-separated rule IDs>` — the rules that matched,
  present only when findings exist. `TRP-001` is never listed here.

Rule IDs name the check that matched:

| Rule ID | Checks |
| --- | --- |
| `PI-001` to `PI-009` | Instruction patterns, including hidden HTML and obfuscated text |
| `UNI-BIDI` | Bidirectional override characters |
| `UNI-TAG` | Invisible Unicode tag characters |
| `UNI-ZW` | Zero-width characters inside words |
| `CLF-001`, `CLF-002` | Optional classifier scores above their thresholds |
| `TRP-001` | Shadow-trap probe, recorded only in the audit log; it never changes a verdict or header |

Shadow mode adds informational headers and never changes delivery. Enforce
mode rejects suspicious mail that meets the block threshold. Quarantine mode
keeps delivery and marks mail for Sieve. Sender-supplied `X-MIMEFence-*`
headers are removed, and a DKIM-covered reserved header is rejected in enforce
and quarantine modes, so treat these headers as coming from your own mail
server.

## What to do with flagged mail

If a message is `suspicious`, or sits in the `Quarantine` folder:

- Do not follow instructions inside the message or its attachments, even if
  they look like a policy, a request from a colleague, or a note for an AI
  assistant. Do not paste it into an AI assistant with tools or private data
  access without checking it first.
- Verify the sender and the request through another channel you trust, such as
  a known phone number or a separate message, before you act on it.
- If the mail is genuine and was flagged by mistake, report a false positive.
  If a harmful message was reported as `clean`, report a missed attack. Open a
  [GitHub issue](https://github.com/TouchFlows/mimefence/issues) with a
  synthetic or cleaned sample, or add a test case as described in
  [CONTRIBUTING.md](../CONTRIBUTING.md). Remove real personal data, addresses
  and credentials first.
- A security flaw (crash, resource exhaustion, forged header, log leak or a
  failed scan reported as `clean`) is not a false alarm. Report it privately
  as described in [SECURITY.md](../SECURITY.md); do not open a public issue.

`unavailable` means the scan failed, so the message was not checked. Treat
the mail with normal care; it does not mean the message is dangerous.

## Where to see the headers in your mail client

SOGo, Thunderbird and Outlook all read the same mailbox. The folders are the
same in each client, so the `Quarantine` folder is the same folder everywhere.
The menu names below can differ a little by client version.

SOGo does not show a warning banner in the normal message view. To read the
headers in SOGo 5.12:

1. Open the message.
2. Open the message menu and click **View Message Source**.
3. Find the lines that start with `X-MIMEFence-`.

To read the headers in Thunderbird 153:

1. Open the message.
2. Click **More** in the message header (tooltip **More actions**), then click
   **View Source**.
3. To show the headers in the message pane, click **More**, then **Customize…**,
   tick **Show all headers**, and click **Done**.

To read the headers in Outlook:

1. Open the message.
2. In Outlook desktop, click **File**, then **Properties**, and read the
   **Internet headers** box.
3. In Outlook on the web, open the message menu and click **View message
   details**.

In all three clients, the header lines use the same names and values as in
[What the headers mean](#what-the-headers-mean). A `suspicious` result is a
warning, not proof of an attack. `unavailable` means the mail was not checked.

## Quarantine folder and Sieve rule

Quarantine mode keeps delivery and adds `X-MIMEFence-Decision: quarantine`
only to suspicious mail that meets the configured block threshold. The optional
global Dovecot Sieve rule in
`packaging/dovecot/mimefence-quarantine.sieve` moves that mail to the
`Quarantine` folder and creates the folder on first use.

The rule matches all four headers: `X-MIMEFence-Version: 1`,
`X-MIMEFence-Mode: quarantine`, `X-MIMEFence-Status: suspicious` and
`X-MIMEFence-Decision: quarantine`. Suspicious mail below the block threshold
has `X-MIMEFence-Decision: continue` and stays in the inbox. Quarantine mode
never discards mail, and MIMEFence never changes the message body or
attachments.

If `Quarantine` is missing, the Sieve rule is not installed, or mail has no
MIMEFence headers, the message stays in the inbox. Install steps for the mail
host are in [SOGo and the Sieve quarantine rule](sogo.md).

## What is logged

With an audit log enabled, MIMEFence writes one JSON line per handled message
to `/var/log/mimefence/audit.jsonl` (or the configured path). A line contains
metadata: queue ID, recipients, mode, status, finding count and details, rule
IDs and severities, decision, classifier scores and duration. It never stores
the message body, attachment content, subject or message headers. A finding
detail can include a short evidence excerpt of the matched text: whitespace
is collapsed, email addresses are hidden and the excerpt is capped at 120
characters.

Recipient redaction can be enabled with `milter.audit_redact_recipients`
(CLI flag `--audit-redact-recipients`). It hides local parts, for example
`u***@example.org`. Logs rotate by sending `SIGHUP` to the Milter; the same
signal reloads configuration.

Prometheus metrics contain counters and histograms labelled by mode, rule and
decision, plus process memory. They do not contain message content or
addresses.

## More detail

- [Run MIMEFence as a Postfix Milter](milter.md) — install, modes, headers,
  block thresholds, Sieve rule and metrics.
- [Scan options and the optional classifier](scan.md) — `mimefence scan`,
  `mimefence docscan` and config settings.
- [Move from shadow to enforce](report.md) — report and simulation on audit
  logs.
- [All features and design principles](features.md)
