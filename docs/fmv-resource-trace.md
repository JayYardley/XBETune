# Finite FMV resource correlation

Four original call sites in one isolated diagnostic: texture creation,
level-zero view return, completed surface lock call and Bink copy entry.
Require one nontruncated local resource chain, conventional checked SDK
signatures/cleanup, exact original calls, fixed initially zero mapped
texture output slot and disjoint preloaded storage. Only the fixed slot
is read by the new wrapper; no resource or dynamic argument pointer
is dereferenced. No extra game call, disk I/O or argument modification.
The surface lock return register is deliberately not interpreted as
HRESULT: its return semantics are not qualified for all Xbox builds.

The 32-event prefix uses a shared active counter and sticky overlap fault.
Original calls proceed without blocking; the decoder wrapper tail jumps.
Raw pointer values stay in local readback and are compared only during
summarization; reports include bounded counts, not pointers. A matched
view input and returned surface, matching lock operand, then a copy entry
with compatible scalar arguments is a conditional selected sequence.
A changed or repeated texture generation, unknown event, mismatching
surface or missing lock remains ambiguous. No claim about lock success,
pointer/pitch identity, copy completion, release, resets, alias closure,
physical memory or patch eligibility. A capped prefix is not a full run.

Existing stage probe descriptor and report sanitizer support the trace.
Both local code and all four live hooks are checked around stable readback.
Optional advanced debugger only; automatic unified integration and
expanded workspace selection still outstanding.
