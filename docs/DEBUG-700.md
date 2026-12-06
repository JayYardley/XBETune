# XBETune v0.7.0-debug.700 — Revision 173

Experimental Windows x64 portable prerelease. This integrates revisions 159–172 and release preparation. Keep original game backups. No physical Xbox success, native 720p success, complete gameplay navigation, recovered physical RAM or improved FPS is claimed from this build alone.

## Changes
- Reuse private verified XISO assets across diagnostic executables, including differing XBE sizes, and firmware retries.
- Bind xemu Player 1 to keyboard; target the private emulator window, with key release and controller-poll/visual feedback. Background delivery remains to be qualified on Windows.
- Observe checked linear arenas, variable-size bumps, scoped allocation/release lifetimes and original-mode memory headroom.
- Explore up to four independent original-resolution optimization trials, with conservative smaller retries and output arena rediscovery.
- Observe conventional graphics calls, two explicitly checked LTCG register conventions, texture-backed targets, mip surfaces, backbuffers, viewport and binding relationships. Require recurring coherent graph evidence before reconstruction.
- Retain independently validated working arena changes when constructing eligible HD experiments. Native rendering remains preferred to adaptive/hybrid and scaled alternatives.
- Reduce emulator monitor request overhead and reject media reuse when source metadata changes during packing.

## What to test
Start with a complete extracted game or disc image and the actual console RAM profile. Check the emulator status, keyboard activity, asset-reuse indication, allocator and surface observations, and the original-resolution optimization step. Test resulting experimental patches on real hardware when available, including menu, gameplay, level transitions and FMV. Share session reports after reviewing them.

## Limits
Unknown heap managers, arbitrary resource consumers, GPU pitch/tiling, general optimized calling conventions, real-game navigation and hardware qualification are not fully supported. Debug prerelease CI validates software and packaging, not real-game or physical console behavior. Windows background keyboard delivery and graphics capture remain experimental.

Separate portable packages: XBETune Debug, diagnostic overlay patcher and INI editor. The release includes an update index and SHA256 checksums.

Credits: Mulzoffh, Grimdoomer, XbSymbolDatabase/Cxbx-Reloaded, xemu, xdvdfs, xverter, nxdk; see bundled THIRD-PARTY-NOTICES.md.
