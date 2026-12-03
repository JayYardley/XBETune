# Independent development and provenance

This is independent, clean-room-inspired development, not a formal clean-room certification. Earlier research included reviewing the publicly visible Xbox HD Patcher project; that research is not concealed. The same developer/assistant has seen that material, so do not claim a separated clean-room team or guarantee binary dissimilarity.

## Allowed inputs
- User-owned, lawfully obtained unmodified game executables; synthetic fixtures; user-supplied runtime observations.
- Public hardware and ABI documentation (XboxDevWiki XBE and kernel documentation, nxdk/OpenXDK interface declarations), with links retained.
- Existing XBETune analysis, original generators, and properly licensed dependencies with their notices preserved.

## Boundaries
- Do not copy third-party patch payloads, game offsets, assembly routines, JSON tables, or substitute cosmetic rewrites for independent implementation.
- Do not claim a distinct machine-code sequence proves independent authorship; ISA constraints can produce identical instructions.
- Keep research references, known assumptions, and source/binary hashes in documentation and external journals. Do not remove existing attribution, licenses or provenance.
- Generated patches must derive addresses and expected bytes from the actual input and generate replacement instructions from documented semantics. No downloaded patch payloads are needed by the adaptive generator.
- Separate imported community/reference patch workflows from independent generation; do not relabel imported bytes as independently generated.
- Test synthetic fixtures, exact rollback and deterministic generation. Validate on xemu and physical hardware before stating runtime support.

## References
- https://github.com/mulzoffh/xbox-hd-patcher — prior conceptual research, not a code dependency.
- https://xboxdevwiki.net/Xbe — executable structure and section digest.
- https://xboxdevwiki.net/Kernel — kernel exports.
- https://github.com/XboxDev/OpenXDK/blob/master/src/xboxkrnl/xboxkrnl.exe.def — ordinal/stack conventions.
- https://github.com/XboxDev/nxdk — public interfaces, subject to upstream licenses.

No claim of legal clearance, formal clean-room certification or hardware verification is made by these tests.

## Authorized upstream integration

The XBETune maintainer reports permission from Mulzoffh to integrate Xbox HD Patcher. The original definition files are retained at pinned revision 8d13f55bebbe1f8546c33e4795a5caa0589b012d. They are a distinct credited source, not independently generated XBETune work. Earlier restrictions still apply to XBETune's independent generator. No public license file was found; retain notices and confirm redistribution terms in writing. See bundled CREDITS.txt and the in-app source link.
