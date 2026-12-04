XBETune Diagnostic Overlay Patcher
=================================
Run diag-overlay-patcher.exe from its portable folder. Drop a stock or
previously patched XBE. Choose No overlay, Basic or Advanced. Check
compatibility or save a separate executable. Keep the input and sidecars.
No game data is uploaded.

Basic: FPS (presentation-call rate) and current free MiB.
Advanced: also total/minimum free RAM, presentation interval and history,
nominal framebuffer estimate and selected allocation failures where
recognised. CPU utilisation is not yet measured. Dashes mean unavailable.
No extra framebuffer or runtime allocation. Actual rendering cost varies.

Shared storage: XboxImageXploder by Grimdoomer
https://github.com/grimdoomer/XboxImageXploder
Pinned upstream commit: 5973eb2855b337b4deebaf7c8eb7c1455e115478
Both Windows packages build the unmodified upstream tool and include it
under tools/XboxImageXploder with its upstream README and attribution.
The upstream repository does not currently declare a standard licence;
bundling is based on the project owner's supplied permission.
A trusted explicit helper path or XBETUNE_XPLODER can override the bundle.

The storage-only test creates a 64 KiB workspace (32 KiB code, 32 KiB data).
No game code is changed. Both sections must succeed; the original file is
never passed to the allocator. Exact rollback is available through the
journal. No native independent-header-space fallback is used for this
workflow. No overlay does not allocate additional RAM automatically.

The adapter needs compatible rendering hooks, imports and unused storage.
LTCG, missing symbols and unsupported layouts may prevent injection.
General patch workspace consumers and INI runtime hooks remain outstanding.
Test cold startup, menus, FMV, gameplay and transitions on hardware.
Compare the same scene with the uninstrumented executable.

Permanent acknowledgements
--------------------------
mulzoffh — for their extensive research with Xbox HD Patcher.
https://github.com/mulzoffh/xbox-hd-patcher
Grimdoomer — for their tool XboxImageXploder.
https://github.com/grimdoomer/XboxImageXploder
Original authorship remains with the respective creators.

Batch test XBE expansion: select up to 256 local XBEs, choose an output
folder, and the standalone tool prepares independently verified storage
controls in numbered subfolders. report.json lists structural results and
specific blockers without uploading game files. A pass is not a boot test.
The preflight now detects tight header capacity and verifies relocated
library-feature metadata, debug names, preserved PE bytes and CodeView
pointer restoration where the original target is file-backed. No fallback
to another section allocator is attempted.
