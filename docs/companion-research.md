# XBETune | Companion: desktop research triage

Canonical repository: https://github.com/JayYardley/XBETune-Companion .
The formerly named Overlay application is now Companion; overlay remains
a display feature. Keep XBT1/XBS1 and legacy Python filenames stable.

Desktop can import raw .xbt records or scoped JSON sessions and compare two
JSON captures in the existing Debugger tab. Results stay separate from
qualified diagnostics and can be exported as a JSON snapshot. No console
connection or patch is initiated. Stage labels, sample scope and candidate
identity are still unverified. No forced xemu use.

The offline normalized allocation event contract is a proposal for later
adapter development, NOT an agreed console wire format. It binds a trace
to the canonical capture SHA256 (association only, not authentication).
Selected site manifest uses opaque small IDs and declared domains. Every
successful allocation has a monotonically increasing allocation ID,
independent of guest addresses; release references that ID. Failed
allocation has ID zero. Timestamps use the same host elapsed-ms domain
as the capture. Adapters must explicitly map clocks or refuse conversion;
never treat TSC ticks as milliseconds. Event sequence begins at zero and
must not skip; report dropped/overflow events and initial-live uncertainty.
No raw pointers or executable bytes. Only known-empty selected allocation
scope, no loss, normal end and matching releases permit requested-byte
live/peak totals. Unreleased at end is not a leak. Count allocation requests
separately from simultaneous live bytes. Nested allocator families may
double-count; the producer must select a disjoint observation scope.
Stage-local FMV requested peaks are restricted to allocations starting
during a sampled FMV window, not all live movie buffers. Events between
windows are unassigned. No allocation owner proof, physical savings,
or automatic heap reduction is established by a trace.

Triage is deterministic research-only guidance. Provisional 2 MiB free,
512 KiB FMV transition, 256 KiB FMV requested and 1 MiB graphics requested
thresholds are prioritization hints, not safety criteria. Existing
memory_ledger, memory_event_trace, fmv_memory, arena high-water,
memory_recovery, memory_trial_policy and strategy_knowledge remain
authorities for their existing independently qualified workflows. No
imported research plan alters eligibility, scores in the verified KB,
or executable bytes. Next integrate adapters from verified probes before
automating candidate scheduling. Preserve native/adaptive/hybrid/scaled
priority, memory/performance first, and stand-alone XBE+INI fallback.

The Debugger also accepts an explicit associated allocation JSON trace. The
capture digest must match; no automatic sidecar discovery or trust. The
stage lookup is logarithmic, and coincident stage endpoints stay unassigned.
