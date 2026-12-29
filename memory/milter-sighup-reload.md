# Milter SIGHUP reload scope

Date: 2026-12-28

SIGHUP now also reloads the audit log path, recipient redaction and metrics
address, in addition to mode, thresholds, timeouts, limits and recipient policy.
CLI flags still override the config file. The audit destination (`auditSink`) and
metrics listener (`metricsServer`) live in `cmd/mimefence/milter.go` and
`cmd/mimefence/metrics.go`. A changed audit path or metrics address is opened
before the old one is closed; if it fails, the old destination or listener
stays active and the error is logged. An unchanged non-empty audit path is
reopened for log rotation on every SIGHUP.

Files: `cmd/mimefence/milter.go`, `cmd/mimefence/metrics.go`, `README.md`.
