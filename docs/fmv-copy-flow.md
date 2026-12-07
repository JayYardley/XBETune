# Movie copy destination and conversion research

A narrowly recognized conventional D3DSurface_LockRect uses the existing
signature inventory, a frame-local D3DLOCKED_RECT and whole-surface
arguments. Follow contiguous pushes into the exact named BinkCopyToBuffer
function (not CopyToBufferRect); validate direct call bytes, decoded
cleanup and the destination pointer/pitch fields from the same local.
The public D3D8-era locked-rectangle semantics and Bink copy argument order
were checked against:
https://learn.microsoft.com/en-us/previous-versions/ms886283(v=msdn.10)
https://github.com/TheSuperHackers/bink-sdk-stub/blob/master/bink.h
These are reference semantics only; the local Xbox ABI must match.

Only plain conversion values 3 and 10 are accepted as leads. Any extra
flags, alternate lock APIs, register-forwarded pitch, branches between
calls, unrecognized names, missing or mismatched ABI stay unresolved.
This deliberately narrow pattern does not prove lock success, capacity,
object identity, matching unlock/release, or safe format conversion.
No claim is made that the separate native selector and copy findings
refer to the same texture. The combined review explicitly requires
cross-function linking. No executable modification or new test step.

Memory preparation integrates the bounded copy inventory and combined
review. Synthetic tests exercise the two conversion values, wrong pitch,
wrong pointer, ambiguous cleanup, branch entries and identity checks.
