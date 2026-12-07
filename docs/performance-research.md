# Desktop performance research

Reuse the existing passive original wait/presentation probe. Selected TSC
wait fraction is CPU elapsed time divided by a matched presentation-entry
interval. It is not GPU utilization, completion rate, scanout or FPS.
Single-snapshot guidance is available in the debugger and report triage.
A research profile API accepts explicitly same-run annotated snapshots,
validates exact source/candidate hashes and monotonic cumulative counters,
and never invents intervening intervals. Duplicate polls do not count;
unobserved matches and rejected intervals are separate; stage transitions
are unassigned. A reset or sticky fault invalidates the profile. At least
five observed latest intervals and 80% agreement are exploratory thresholds,
not a full trace or performance qualification. Profile is offline API only.

Original-resolution preparation adds a bounded direct-call risk inventory
from recognized presentation parents. Names for input, simulation,
animation, mission clock, audio, AI, collision, random and streaming are
positive research leads, not semantic proof. Missing names, indirect calls,
global writes and unexplored code prevent render-only certification.
No automatic interval rewrite, fence bypass, update skipping or timing
constant changes. Keep original timing. Use exact matched simulation
counters, gameplay tests, effects/FMVs, physics, audio, input and mission
timers before review of a faster candidate. No Xbox Companion code changed.

Offline analysis CLI: python -m xbetune.sync_research profile.json .
The input has exactly source_sha256, patched_sha256, same_run_attested and
rows (each with a stage and original stage sample). It is not authenticated.
The root discovery itself is limited to 131072 direct edges and 65536
functions in addition to the reachable graph bounds. A truncated graph is
never a render-only certification.
