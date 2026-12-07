# XBETune | Companion integration — foundation

Canonical console repository: https://github.com/JayYardley/XBETune-Companion .\n\nThe desktop app owns analysis, safe patch construction, deployment, evidence
qualification and refinement. A console companion owns measured runtime
observations and launch/instrumentation capabilities. The existing standalone
XBE + INI, manual transfer, and optional emulator workflow remain available.
The desktop application does not require a companion to generate patches.

## Implemented boundary

`python -m xbetune.overlay_companion capture.xbt --title-id 0x12345678`
reads a binary file containing consecutive 64-byte little-endian XBT1 v1
records and emits a JSON observation summary. It validates record size,
version, validity flags, page ranges, title consistency, sequence ordering,
clock ordering, and stable reported kernel/physical totals. Sequence gaps
and minimum-free counter regressions are visible. Missing values remain
null. This is an offline development tool, not a new user-facing workflow.
It does not edit executables or require dependencies from another repository.

These records are deliberately unbound. No v1 capture can establish
executable SHA-256, exact deployed candidate, live connection, allocation
lifetime, actual FPS, simulation correctness, or native scene resolution.
Memory page counters can overlap. A physical total is the reported kernel
total, not necessarily installed hardware capacity. Sampled frame duration
is not an exhaustive frame-time trace. Do not feed this report into an
automatic patch approval or memory-reduction decision.

## Integration milestones

1. Versioned session envelope: challenge/response, nonce, title and deployed
   candidate identity with trusted readback, hardware and actual kernel
   profile, capabilities, producer/version, bounded records, sequence/loss,
   clock domain and explicit sampling scope. Acknowledged controls and
   freshness determine connection state. Do not expose arbitrary memory
   writes; default to local-network read-only instrumentation with opt-in
   testing. No listener is added by this milestone.
2. Connect the existing debugger UI and unified diagnostics through an
   adapter that preserves unknown/unsupported and existing hardware-only
   paths. Let users start one session and finish when they have exercised
   gameplay. Local capture fallback; no forced time limit. Keep the
   original executable, stage rollback-safe candidate/INI pairs, and
   account for instrumentation memory and runtime overhead.
3. Correlate allocator lifetimes, surface ownership, render passes, stage
   coverage and failure checkpoints with static candidates. A baseline
   and one controlled change on the same build/hardware/configuration
   must precede memory-reclamation approval. A minimum free page count
   alone cannot establish the size or safety of a heap reduction.
4. Add reusable structural research patterns, not transferable addresses:
   native decoder output format alternatives (verify creation, pitch,
   conversion, sampling, release and in-level FMV transitions); graphics
   dependency groups (size, format, pitch, depth, viewport, sampling,
   resolve); scene/HUD/menu/movie/replay coordinate domains; shadow
   surface reduction with consumers and fence profiling. Distinguish
   measured physical savings from calculated nominal savings.
5. Separate simulation timing from presentation. Mixed update/draw
   routines require side-effect classification, input-edge preservation,
   camera interpolation, clock/animation/audio/physics qualification and
   adaptive render admission. An interval edit is not a qualified FPS
   patch. Fence waiting is not GPU execution time. Never skip a fence
   without proven dependency safety. Preserve stock timing fallback.
6. Optimise memory and performance before attempting native HD; prefer
   native resolution, then adaptive, hybrid and scaled last. Qualification
   remains per exact XBE and hardware profile. No game binaries or
   title-specific offsets are introduced by this integration.

## Acceptance gates

Host codec parity and malformed input tests, identity mismatch and stale
session rejection, transport replay/loss handling, instrumented versus
original memory overhead, xemu qualification when configured, and genuine
physical Xbox capture. Regressions in video, audio, mission timers,
controls, FMV, menus, or scene detail prevent automatic promotion.
No live runtime, networking, GUI integration or hardware claims are made
by the offline reader alone.
