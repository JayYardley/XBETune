# Bounded continuous FMV lifecycle observation

Unified diagnostics prefer an optional rolling FMV component when a
unique prior resource chain and a bounded set (1–4) of exact standard
release calls are rediscovered from the literal slot audit. It uses
2064 bytes of state: 16-byte header, latest 32 selected events, first
32 selected lifecycle events (creation, level-zero view, release).
The monotonic selected event counter does not wrap silently; saturation
and overlapping instrumented calls fault. The native wrappers preserve
the original call and cleanup and never dereference a dynamic resource
pointer. Release return zero is compared against locally observed
texture/surface identities, not assumed to reclaim physical RAM.

The rolling window loses earlier lock/copy events by design; the
lifecycle prefix avoids being consumed by frequent per-frame copies.
Its own omitted count is explicit. No reconstruction across missing
events, no complete release/alias closure, no completed-copy or actual
lock success claim. Raw pointers remain in local memory reads only.
A new creation can be correlated after a selected matching texture
release and a zero prior output slot; any other generation is ambiguous.
No inference about whether a movie played correctly or RAM was reclaimed.

If release discovery, placement, ABI or hook coexistence fails, the
original finite FMV component is attempted, then existing non-FMV
diagnostics continue. Both movie components are optional in adaptive
collection; the local research planner accepts only identity-scoped
sanitized observations. No additional mandatory test or patch approval.
Tests exercise native ring wrap, release ABI, zero/nonzero returns,
sequence consistency, omission, repeated generations and sanitization.
