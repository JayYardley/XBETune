# FMV lifetime and reference audit

After conditional texture/surface slot linkage, scan mapped file-backed
sections for selected exact 32-bit slot literals (32 MiB total budget,
128 slots, 4096 matches, 2 MiB function decode budget). Decode containing
discovered functions only. Distinguish expected creation/accessor/lock
references, writes, clears, possible aliases, address escape, data
literals and unresolved pointer arguments. Recognized release, unlock
and texture binding are local call leads and require exact standard
signatures and raw direct-call bytes. Unlock remains unavailable when
the existing signature database does not recognize that API. No ABI
guess, no new release calls, and no assumption that Release reaches
reference count zero. Unknown references and truncation remain visible.

Literal references are not complete alias coverage: computed addresses,
object-relative fields, indirect calls and dynamic writes are outside
the proof. No ordering of operations across functions is inferred.
No patch eligibility or physical memory savings are established.

The audit runs only when the existing local resource chain yields slots.
Synthetic tests distinguish release, clear, alias, escape, unknown ABI,
branch interference and bounded cancellation. Stage on a child branch
to preserve the currently running corrected baseline CI; integrate
only after complete verification.
