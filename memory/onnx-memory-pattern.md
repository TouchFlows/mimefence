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
