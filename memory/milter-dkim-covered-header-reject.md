# Milter: reject external mail with DKIM-covered X-MIMEFence headers

Date: 2026-12-29

## Decision

External inbound mail with a sender-supplied `X-MIMEFence-*` header covered by
a `DKIM-Signature` `h=` tag is rejected by the Milter in `enforce` and
`quarantine` modes only. Shadow mode never changes delivery.

## Why

Deleting the header would break the DKIM signature. Keeping it and adding no
result headers would let a forged value reach Sieve or the mailbox. Rejecting
keeps the invariant that no untrusted `X-MIMEFence-*` value is delivered.

## Scope

- Applies to external inbound mail in enforce and quarantine modes only.
- Shadow mode and non-external mail keep the old rule: covered header is kept,
  no result headers are added, delivery continues. Shadow mode must not use a
  Sieve rule that trusts `X-MIMEFence-*` headers.
- Chose this over rejecting in shadow mode, because shadow mode promises never
  to change delivery. Chose reject over keeping the header, because a forged
  value next to no result is unsafe for Sieve.
- No header changes and no added headers on reject. Audit decision is `reject`.
- Oversized mail drops buffered headers but not the bounded DKIM `h=`
  tracking, so the same reject rule applies after the size limit is hit.
  Chose a bounded signed-name set (cap `maxDKIMSignedNames`, reserved names
  only) over keeping all headers, because headers are dropped to bound memory.
- Tests: `internal/adapter/milter/milter_test.go`
  (`TestDKIMCoveredReservedHeaderRejected`,
  `TestDKIMCoveredReservedHeaderNonExternalKept`),
  `internal/adapter/milter/audit_test.go`
  (`TestAuditLogDKIMCoveredHeaderReject`),
  `internal/adapter/milter/limits_test.go`
  (`TestMessageSizeLimitDKIMCoveredReservedHeader`).
