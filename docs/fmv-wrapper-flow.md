# Object-relative FMV research

Many engines use heap-allocated wrappers rather than absolute resource
slots. Inventory two bounded local patterns rooted in a named, decoded
Bink copy: a conventional surface lock with a dynamic conversion field
on the same nonvolatile wrapper base; or a minimal cdecl adapter
passing the locked rectangle and a distinct mode output back into the
same caller's frame. Require exact original direct calls, recognized
surface lock signature and return cleanup, preserved wrapper register,
distinct fields/locals, frame capacity, original pitch/pointer flow,
ordinary 32-bit pushes and no alternate indexed branch entry.
The adapter leaves HRESULT in EAX, saves/restores its base register,
and has no other calls or branches. Reports contain field offsets,
selected call VAs and proof limitations, not heap contents or code bytes.

This is static research only. An equal field offset across unrelated
objects is not a resource identity. The original mode mapping, creation,
texture versus surface ownership, success paths, lifetime, computed
aliases and complete consumer coverage are unresolved. Do not use the
new inventory to authorize a patch or a diagnostic hook. Static scan
budget, cancellation, and source identity remain explicit. No commercial
binary or title-specific addresses imported. Synthetic decoded fixtures
cover both shapes and negative cases. The Steel Battalion wrapper may
have a different ABI/format translation and is not claimed supported.

Also restrict standalone FMV preflight to its original-mode experiment
target and reject unsaved nonvolatile format-result registers in the
minimal helper. No change to the published revision 216 release.
