# Adaptive graphics lab — experimental

Independent implementation of research concepts; no external game patch bytes, offsets or source included. Background reading: https://github.com/mulzoffh/xbox-hd-patcher (research provenance only; no dependency).

- Hardware & fallback: configurable 64/128/256 MiB budgets, buffering, MSAA, colour/depth and enabled mode constraints. Uses the existing model. Not an executable fallback hook.
- Engine evidence: filters real scanner findings, discovered symbols and kernel call sites for memory, FMV, pacing and rendering. No claim of automatic allocator or decoder identification.
- Runtime diagnostics: manually verified direct CALL trampoline with atomic 32-bit counter. Exports a separate instrumented XBE with a native rollback journal after a dry-run; original XBE is not modified. User must validate unused padding, register/flag preservation requirements, once-per-frame semantics, executable section integrity and modified-XBE loader compatibility. No overlay, RAM sampling or hardware testing yet.
- Timing & calibration: measures rate from two external debugger samples and computes CPU clock ratio. Does not patch game timers.
- Cross-revision: export and compare normalized fingerprint manifests in the GUI; ambiguous matches retained. Existing fingerprint and analysis engine unchanged.

Outstanding: automated D3D scaling and adaptive runtime mode selection, runtime RAM detection and heap instrumentation, in-game overlay, timing correction injection, safe section growth and digest handling, GPU tile/depth modifications, FMV allocation patching, semantic cross-revision relocation, physical Xbox verification. Existing 720p lab/manual tools remain available. No guaranteed compatibility or originality of incidental machine-code sequences.

Additional GUI tools: export static mode recipes using the existing analyzer (colour/depth assumptions are not applied), import external free-memory CSV and calculate minimum observed headroom. These are not autonomous runtime patches.
