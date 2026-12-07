# Companion observation capture and comparison

Desktop branch only. Integrates the proposed XBS1 session object without
requiring a change to XBT1. No live socket listener, console sender, or
UI is installed here. A future single-owner controller calls Recorder.observe
after each accepted frame and Recorder.mark at explicit host annotations.
Never infer a game phase from an annotation alone. Finalize before closing
the session, or keep failure/disconnect/stale status.

The capture stores an allowlisted local declaration (source/candidate/INI
hashes, hardware, environment, scenario, instrumentation, variant) and bounded
metric rows. No raw executable, secret, MAC, endpoint, challenge or arbitrary
guest data. Imported captures are structurally validated but not authenticated.
Save is exclusive (does not overwrite an existing run). JSON size and row
count are bounded. Exported captures remain research-only; don't import into
the existing verified report/KB qualification pathways.

Use python -m xbetune.companion_capture baseline.json to summarize, or add
--compare candidate.json for an exploratory paired comparison. The future
desktop UI can call the same API. Require independent run IDs, identical source,
declared hardware, instrumentation and scenario; a different candidate or
configuration, distinct variant labels, matching observed physical total
and kernel build, identical stage order. Stage segments are not combined
even if labels repeat. Require at least ten complete metric samples over
five seconds, no observed loss, no host gap above 2.5 seconds, normal
finish, and similar sample count and span (within 25% ratio) before a
metric comparison. These are exploratory defaults, not qualification
thresholds. No delta is emitted for an inadequate metric. Capture can miss
unobserved events and is not a complete frame trace.

Frame statistics use nearest-rank p95 of sampled durations; no automatic FPS
claim. Use per-stage observed free-page minima, never subtract kernel counters
or assume the lifetime minimum occurred in the current phase. Negative
headroom delta >256 KiB or p95 sampled frame increase >2 ms suggests review,
not a causal diagnosis. FMV and heavy-effects annotations generate
investigation leads only, never game-specific offsets or executable edits.

## Next evidence milestones

* Add capture controller and user-visible UI only after agreement on the
  console transport/producer. Preserve XBDM and hardware-only flows.
* Add independently verified launch identity, INI readback and instrumentation
  cost. Keep these separate from authenticated producer claims.
* Extend capabilities with allocation events (owner, requested size,
  allocation/free pairing, lifetime, failure, scope, overflow), render
  target lifetimes, and synchronization timings. XBT1 alone cannot provide
  these, so no invented heap or fence data in the current UI.
* Establish per-stage repeatability, baseline equivalence, and coverage
  through menus, loading, in-level FMV, effects, pause and mission end.
* Reuse the existing memory ledger, FMV discovery, frame timing and
  structural strategy modules when real compatible evidence arrives. No
  automatic candidate promotion or KB write from this prototype.

A normal finish with an unrecorded tail or an empty final annotated stage
is demoted to incomplete. Observe each pending sample before changing the
stage. Adjacent gameplay / FMV / gameplay segments additionally report the
pre-gameplay median to FMV minimum free-memory dip, recovery to the
post-gameplay median, and post-minus-pre difference, only when all three
have sufficient coverage. These values do not identify the owner, heap,
or reclaimable memory; caching, loading and unrelated allocations may
explain the same pattern.
