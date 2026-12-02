# Adaptive graphics lab — experimental

Independent implementation of research concepts; no external game patch bytes, offsets or source included. Background reading: https://github.com/mulzoffh/xbox-hd-patcher (research provenance only; no dependency).

- Hardware & fallback: configurable 64/128/256 MiB budgets, buffering, MSAA, colour/depth and enabled mode constraints. Uses the existing model. Not an executable fallback hook.
- Engine evidence: filters real scanner findings, discovered symbols and kernel call sites for memory, FMV, pacing and rendering. No claim of automatic allocator or decoder identification.
- Runtime diagnostics: manually verified direct CALL trampoline with atomic 32-bit counter. Exports a separate instrumented XBE with a native rollback journal after a dry-run; original XBE is not modified. User must validate unused padding, register/flag preservation requirements, once-per-frame semantics, executable section integrity and modified-XBE loader compatibility. No overlay, RAM sampling or hardware testing yet.
- Timing & calibration: measures rate from two external debugger samples and computes CPU clock ratio. Does not patch game timers.
- Cross-revision: export and compare normalized fingerprint manifests in the GUI; ambiguous matches retained. Existing fingerprint and analysis engine unchanged.

Outstanding: automated D3D scaling and adaptive runtime mode selection, runtime RAM detection and heap instrumentation, in-game overlay, timing correction injection, safe section growth and digest handling, GPU tile/depth modifications, FMV allocation patching, semantic cross-revision relocation, physical Xbox verification. Existing 720p lab/manual tools remain available. No guaranteed compatibility or originality of incidental machine-code sequences.

Additional GUI tools: export static mode recipes using the existing analyzer (colour/depth assumptions are not applied), import external free-memory CSV and calculate minimum observed headroom. These are not autonomous runtime patches.

## Second test increment

- Existing MmQueryStatistics (ordinal 181) import: injectable physical-page probe with a minimum available-pages watermark. Caller verifies safe execution context and unused data/code; probe requires a pre-existing import. Uses the public nxdk MM_STATISTICS ABI (https://github.com/XboxDev/nxdk/blob/master/lib/xboxkrnl/xboxkrnl.h) and ordinal documented at https://github.com/XboxDev/OpenXDK/blob/master/src/xboxkrnl/xboxkrnl.exe.def.
- Optional guarded 720p upgrade at a manually verified first-argument present-parameters call; original 640x480 dimensions and memory thresholds required. Does not change flags, formats, viewport, or retry CreateDevice on failure. Confirm dashboard and engine support independently.
- Changed-section digest repair using length-prefixed SHA1, documented at https://xboxdevwiki.net/Xbe. RSA header signature is not repaired. Modified-XBE-compatible loader is required; no hardware verification.
- Conservative final section expansion, with original backup. Other layouts refused. Reload and rescan expanded copies.
- Expert scalar experiments for independently identified allocators, FMV, timing, GPU and scaling sites. These are not automatic semantic identification or game-specific fixes.

Remaining: automatic ABI recognition, kernel import insertion, true allocation-failure retry, in-game overlays, heap discovery/telemetry, CPU frequency correction, render scaling integration, semantic FMV and GPU patch generation, general section insertion and physical Xbox tests.

## Numeric overlay experiment

Independent rectangle glyph generation and x86 frame-rate sampler using existing KeQueryPerformanceCounter / KeQueryPerformanceFrequency imports (ordinals 126/127, OpenXDK export documentation). Six Clear calls per frame draw two three-digit rows: measured call rate and minimum physical free MiB from an independently installed probe. Clear flags and the six-argument stdcall ABI must be verified for the title. This does not automatically locate the presentation hook or support per-engine heaps. No physical execution verified. If the counter frequency exceeds 32 bits or the frame hook stalls longer than a low-tick wrap, measurement is not reliable. Code and data are generated locally; no external payloads.

## Engine experiments increment

A new guided workspace provides named direct-call discovery and padding candidates, a 720p-to-original HRESULT retry adapter (one verified 52-byte writable PP argument, stdcall ret 4, retry-safe creation), a measured CPU frequency ratio adapter for unsigned cycle-delta functions (zero stack arguments, EAX result), live engine free-byte counters (current/min for one or two verified DWORDs), structural viewport/render-target recipes, and reviewed push-imm32 edits at named FMV/GPU/scaling calls. All exported test copies receive section digest updates and rollback journals. Tests cover generated instruction decoding, branch targets, patch byte round trips, ABI rejection and overlap checks.

These are constrained experiments, not a universal automatic patcher. The retry adapter cannot clean up partial failed initialization; the user must verify safe reentry, output mode and parameter layout. Clock correction does not dynamically measure CPU frequency or handle arbitrary timer functions. Heap discovery still needs semantic identification of the counters; FMV and GPU argument edits do not automatically choose safe buffer sizes, tile descriptors or compression flags. Discovery is automatic for supported named calls and candidate storage, but runtime safety and unknown symbols remain unresolved. No game hardware tests performed.

## Deep discovery and placement

Bounded structural scan finds unsigned cycle-delta leads (RDTSC plus subtraction), paired absolute DWORD increment/decrement sites, allocator calls near named FMV decoders, and direct call sites from independently detected symbols or confirmed KB labels. Reports include blockers and scan coverage. The GUI can populate call/heap addresses and select size-matched padding automatically, excluding discovered function spans, cross-references, call targets, entry point, and kernel imports. Static evidence does not prove heap semantics, timing semantics, or unused runtime storage. Every parameter edit clears the review confirmation. No autonomous FMV size or GPU compression change is inferred.

## Performance and independent development audit

Discovery now caches decoded functions in a bounded LRU, shares ABI checks per target, verifies decoded direct calls against current bytes without repeated caller disassembly, skips oversized functions instead of terminating the entire pass, and reports decode count/cache hits/elapsed time. Repeat opening of the same result uses a GUI cache. Existing analyzer records direct branch destinations to protect injection storage. FPS overlay caches valid counter frequency after initialization (assumes stable kernel counter frequency in a session). No hardware FPS or timing improvement measured yet.

See [independent development policy](INDEPENDENT-DEVELOPMENT.md). No external patch definitions or byte payloads added in this change.
