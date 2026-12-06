# XBETune v0.7.0-debug.701 — Revision 185
Experimental Windows x64 portable prerelease. Includes revisions 176–185.
- Original-mode unified diagnostic candidate with a bounded 64 KiB workspace; compatible memory, allocation, arena, display/scanout, surface and input observations share a boot. Overlapping or unsupported probes remain isolated.
- Adaptive observation window (120–360 seconds), gameplay guidance, manual xemu mode, finish-and-retain action, and a physical-only preference.
- Reuse verified game assets and avoid isolated tests for already covered evidence. At most two automatic follow-ups after a useful unified boot. A failed unified candidate can still fall back to isolated probes.
- Physical Xbox only: attempt the INI-controlled overlay and compatible unified observers together. Preserve overlay-only fallback. Transfer the XBE and INI manually or by verified FTP, retain host metadata, and optionally read the combined probe through supported XBDM. The combined variant does not enable legacy remote overlay controls; use the INI.
- Original resolution memory/performance investigation remains before HD development, with native rendering preferred.
## Test
Back up the original XBE. In xemu or on Xbox, navigate menus, load a save, exercise gameplay and effects, pause and change areas. Review per-component evidence; share session reports. Hardware-only users may use the copy-to-xbox folder without xemu.
## Limits
Software and packaging checks are required before publication; they do not prove real-game boot, renderer compatibility, reclaimed memory, native 720p, or hardware performance. Managed OXOS guest qualification has previously failed. Physical capture is a snapshot, not a complete workload qualification. Unsupported games retain fallback routes.
Credits: Mulzoffh, Grimdoomer, XbSymbolDatabase/Cxbx-Reloaded, xemu, xdvdfs, xverter, nxdk; see THIRD-PARTY-NOTICES.md.

Revision 185: corrected manual-retry regression fixture and added automatic selection and stale-callback tests. Installed missing Python dependencies in managed guest qualification. Revision 184 packaging succeeded, but its single failing regression blocked publication.
