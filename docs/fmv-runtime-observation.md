# Passive FMV texture creation observation

The existing surface result probe is extended to the conventional seven
argument CreateTexture stdcall ABI. It duplicates arguments in their
original order, calls the original exactly once, preserves callee
register/flag results, and returns using the original 28-byte cleanup.
Records last successful requested width/height/format, completed and
failed HRESULT counts. No output-pointer dereference, additional graphics
calls, disk I/O or texture format changes. Contention remains a sticky
coverage fault. Actual dimensions/pitch, allocation success beyond the
HRESULT, texture identity, physical storage and movie correctness remain
unverified. A successful request is not evidence of successful movie
playback. No new runtime protocol or Companion dependency.

Selection requires a unique, non-truncated conditional FMV resource chain,
recognized SDK signature, exact decoded direct call, supported return
cleanup, disjoint preloaded executable and writable storage, and existing
stage-probe descriptor/identity checks. Multiple or incomplete paths
refuse the optional probe. The debugger's existing surface preparation
dialog exposes it; normal original-resolution memory preparation emits
a static availability lead, not a mandatory test. The existing placement
engine still may refuse a title; no automatic workspace expansion is
added in this batch. Future work: integrate into the unified runtime
bundle, observe actual lock results and selected resource lifetimes, and
then qualify an isolated format trial.

Synthetic Unicorn tests cover the seven-argument ABI, preserved stack,
return and flags, success versus failure, format argument index and
invalid proof flags. Selection tests cover ambiguity and truncation.
