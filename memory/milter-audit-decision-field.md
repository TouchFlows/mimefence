# Milter audit decision field

Date: 2026-12-28

On `feat/milter-ops-hardening`, the Milter audit JSON field `action` was renamed
to `decision` (values: `continue`, `reject`, `quarantine`) and the new
`X-MIMEFence-Decision` header was added. The decision is separate from the scan
status, so enforce-mode suspicious mail below the block threshold records status
`suspicious` with decision `continue`.

The user confirmed on 2026-12-28 that no tool or consumer reads the old `action`
field yet. Any future audit consumer must read `decision`. Old audit logs, if any
exist from testing, still contain `action`.

Files: `internal/telemetry/audit.go`, `internal/adapter/milter/milter.go`,
`internal/policy/policy.go`, `README.md`.
