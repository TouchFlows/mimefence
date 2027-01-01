# mimefence memory

- [Milter audit decision field](milter-audit-decision-field.md) — audit JSON `action` was renamed to `decision`; no external consumer yet
- [Milter SIGHUP reload scope](milter-sighup-reload.md) — SIGHUP reloads audit path, redaction and metrics; keep old on failure
- [Milter DKIM-covered reserved header](milter-dkim-covered-header-reject.md) — external mail with a DKIM-covered X-MIMEFence header is rejected
- [Dovecot Sieve quarantine rule](dovecot-sieve-quarantine-rule.md) — optional Sieve rule matches all four trusted headers, uses fileinto :create
- [Deploy path for ns3086](deploy-ns3086-path.md) — Touchflows deploy handles mimefence via go_systemd preset; deploy-on-push on; manual script fallback
- [Shadow smoke test recipient](shadow-smoke-test-recipient.md) — per-recipient shadow and enforce addresses let smoke checks pass while global mode is quarantine
- [ONNX Runtime memory pattern disabled](onnx-memory-pattern.md) — DisableMemPattern cuts the large-scan RSS step; production RSS 488 MiB; alerts tuned to 640/200 MiB
