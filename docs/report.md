# Shadow-to-enforce report

Run the report on an audit log written in shadow mode to see the impact of
switching to enforce or quarantine:

```bash
mimefence report --audit-log /var/log/mimefence/audit.jsonl
# Limit to one time range:
mimefence report --audit-log /var/log/mimefence/audit.jsonl \
  --since 2026-12-01 --until 2026-12-28
# Compare it with a second time range:
mimefence report --audit-log /var/log/mimefence/audit.jsonl \
  --since 2026-12-22 --until 2026-12-28 \
  --compare-since 2026-12-15 --compare-until 2026-12-21
# Simulate proposed enforce settings:
mimefence report --audit-log /var/log/mimefence/audit.jsonl \
  --block-min-severity high --block-rules PI-001,PI-002
# Compare candidate block rule sets at medium and high:
mimefence report --audit-log /var/log/mimefence/audit.jsonl \
  --block-min-severity high --block-rules PI-001 \
  --candidate-block-rules PI-001,CLF-001 \
  --candidate-block-rules PI-002
# Include near-miss band volume and recent suspicious events:
mimefence report --audit-log /var/log/mimefence/audit.jsonl \
  --config /etc/mimefence/mimefence.json --near-miss --recent-suspicious
```

It reads the given audit log and its rotated siblings in the same directory
(`name.1`, `name.2.gz`, and so on, oldest first) and lists the files it read in
`files`. Only numeric rotation suffixes are included. `--since` and `--until`
limit the report to events at or after and at or before the given time. Each
accepts an RFC3339 timestamp or a `YYYY-MM-DD` UTC date; a date covers the
whole UTC day. `--since` must not be after `--until`. All event counts and
simulation results use only the events in range. `--compare-since` and
`--compare-until` add a second report under `comparison` for the same audit
log, using the same validation and block settings. A date covers the whole UTC
day and `--compare-since` must not be after `--compare-until`. Events with a missing or
invalid `time` are left out when either flag is set. It prints JSON with
events, scanned, clean, suspicious, unavailable, malformed line count, the
number of scanned findings with an empty rule ID (`empty_rule_id_findings`), the
top rules and recipients behind suspicious mail, full rule counts and script
counts over scanned mail, and the count, min and max of each recorded raw
classifier score (for
example `attack` and `harmful`), both overall and split by scan status
(`clean`, `suspicious`) in `score_ranges_by_status`. With
`--block-min-severity`, `--block-rules` or `--candidate-block-rules`, it adds
a `simulation` object. Its top-level fields use the selected threshold:
`min_severity` (`medium` by default, or the `--block-min-severity` value),
`would_block`, `would_block_rules` and, when nonzero, `unknown_severity`.
`block_rules` lists the rule filter when set. `threshold_sweep` always lists
both `medium` and `high` with the same `block_rules` filter, in that order.
Each entry has `min_severity`, `would_block`, `would_block_rules` and, when
nonzero, `unknown_severity`. The top-level counts and rules equal the sweep
entry for the selected threshold.

Repeat `--candidate-block-rules ids` to compare alternate block rule sets in
one run. Each value uses the same format as `--block-rules`; an empty value
means all rules. `candidate_block_rules` lists each set in flag order under
`block_rules`. Each set has `thresholds` for `medium` and `high`, in that
order. Each entry has `min_severity`, `would_block` and `extra_would_block`.
`would_block` counts messages the candidate set blocks. `extra_would_block`
counts messages the candidate set blocks that the selected settings (the
`--block-rules` filter, or all rules when unset) do not block at the same
threshold. Unknown or duplicate IDs in `--block-rules` or
`--candidate-block-rules` print a warning to stderr and do not stop the report,
the same way as the Milter settings.

`daily_block_trend` lists one entry per UTC day with dated suspicious events,
oldest first. Each entry has `date`, `suspicious`, `would_block` and
`rejected`. `would_block` uses the selected threshold and `--block-rules`
filter. `rejected` counts events whose audit `decision` is `reject`, so
enforce-mode blocks show next to simulated blocks. Events without a valid
`time` are left out of the daily trend.

`--config` loads classifier thresholds and trap margins for the optional
`--near-miss` and `--recent-suspicious` sections. `--near-miss` adds a
`near_miss` object with the band margins, thresholds, per-output band shares
and the messages whose attack score is in the band. `--recent-suspicious` adds
`recent_suspicious`, the newest suspicious events with redacted evidence for
false-positive review.

The simulation applies the block threshold and block rule list to each
recorded finding, the same way the Milter does. A finding with an empty rule ID
can still count in `would_block`, but adds no entry to `would_block_rules`. For
older audit lines without `finding_details`, it falls back to `max_severity`:
lines without it count as medium for a medium threshold and as
`unknown_severity` for a high threshold. It never contains message content.
