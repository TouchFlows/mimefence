# ONNX Runtime memory pattern disabled

- Decision: call `DisableMemPattern` on the classifier session options in
  `mf_open` (`internal/classifier/onnx/enabled_cgo.go`). PR #62, merge commit
  `e57ad59f4fad`, deployed and smoke-checked on ns3086.
- Why: after a large slow scan a 150 KB clean text run (Fortress-XS int8,
  2 workers) added about 139 MB RSS, mostly ONNX Runtime native arena
  memory. With the memory pattern off the first-scan step was about
  +87 to +92 MB in 3 of 3 runs, the second scan gave back about 20 MB, and
  scan time was unchanged (about 9.2 s).
- Rejected: `DisableCpuMemArena` (RSS rose to 740 MB),
  `memory.enable_memory_arena_shrinkage=cpu` (+118 MB step),
  `arena_extend_strategy=kSameAsRequested` alone (+113 MB), and an arena cap
  (`max_mem=128MB` saved 10 to 25 MB more but failed with out-of-memory scan
  errors at 64 MB and 96 MB).
- Test: `TestSessionDisablesMemPattern` opens a session and checks
  `GetMemPatternEnabled` returns 0.
- Note: `GetMemPatternEnabled` needs ONNX Runtime 1.27 or later; the repo
  uses 1.30.0.

## Production RSS and memory alert tuning

- Metric: `mimefence_process_resident_memory_bytes` reads `/proc/self/statm`
  and includes the ONNX Runtime arena. It matched `VmRSS` byte for byte in
  production. `MemoryCurrent` was about 27.6 to 27.8 MiB lower. Added in PR
  #64.
- Production values on ns3086 with commit `5a310d8`: idle RSS was about
  319 MiB before traffic. The first real traffic at 14:27 to 14:28 UTC on
  2026-12-31 took RSS from about 319 MiB to about 485.4 MiB. The 15-minute
  delta reached 178.6 MiB. RSS settled near 485 to 486 MiB, and 488.4 MiB
  (512,086,016 B) after signed-mail smoke scans.
- Old alerts: `MimefenceMemoryStep` (150 MiB in 15m for 5m) fired from
  14:33:41 to 14:42:26 UTC on the warmup step. `MimefenceMemoryHigh`
  (512 MiB for 10m) did not fire; the live 488.4 MiB was only 24 MiB below
  its threshold.
- Decision: raised `MimefenceMemoryHigh` to 640 MiB and
  `MimefenceMemoryStep` to 200 MiB in PR #66, merge commit `4968d7e`,
  deployed and smoke-checked on ns3086, with the rules installed and
  reloaded in Prometheus there.
- Why 640 MiB: live RSS is about 488 MiB and one large scan adds about
  90 MB, so normal use can reach about 578 MiB. 640 MiB leaves about 62 MiB
  above that. The old pre-fix peak was about 564 MB.
- Why 200 MiB: normal post-restart warmup reached 178.6 MiB over 15m with
  the old 150 MiB threshold. 200 MiB leaves about 21 MiB above that and
  still catches a larger anomalous rise.
