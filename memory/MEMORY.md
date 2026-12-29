# mimefence memory

- [Milter audit decision field](milter-audit-decision-field.md) — audit JSON `action` was renamed to `decision`; no external consumer yet
- [Milter SIGHUP reload scope](milter-sighup-reload.md) — SIGHUP reloads audit path, redaction and metrics; keep old on failure
- [Milter DKIM-covered reserved header](milter-dkim-covered-header-reject.md) — external mail with a DKIM-covered X-MIMEFence header is rejected
- [Dovecot Sieve quarantine rule](dovecot-sieve-quarantine-rule.md) — optional Sieve rule matches all four trusted headers, uses fileinto :create
