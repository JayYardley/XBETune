XBETune Suite Diagnostic Overlay Patcher
=================================
Run diag-overlay-patcher.exe from its portable folder. Drop a stock or
previously patched XBE. Choose Basic or Advanced and click Create overlay. The tool automatically
checks compatibility and prepares the next isolated test. Keep the input and sidecars.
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

Third-party acknowledgements and provenance

XBETune Suite builds upon the work of the following projects. Credits identify upstream work, not a claim that all components are bundled or that all patches originate with XBETune.

- **mulzoffh — Xbox HD Patcher**: extensive research and game-specific definitions integrated with permission as recorded by the maintainer. https://github.com/mulzoffh/xbox-hd-patcher
- **Grimdoomer — XboxImageXploder**: section allocation helper. https://github.com/grimdoomer/XboxImageXploder
- **XbSymbolDatabase authors / Cxbx-Reloaded contributors** (Aaron Robinson / Caustik, PatrickvL, Luke Usher, RadWolfie, jarupxx and other contributors): integrated native SDK symbol recognition. https://github.com/Cxbx-Reloaded/XbSymbolDatabase — pinned 20eced544726f5558c5a408458f38a086cc4e543, MIT; packaged scanner ships upstream license and revision notice.
- **xemu contributors**: emulator, NV2A observations and guest verification. https://github.com/xemu-project/xemu — managed official upstream releases, currently 0.8.139; not redistributed in the main Windows archive. Respect upstream licenses and notices in the official distribution.
- **antangelo and contributors — xdvdfs**: extraction and XISO packaging. https://github.com/antangelo/xdvdfs — managed optional upstream release.
- **blank-query and contributors — xverter**: CCI conversion. https://github.com/blank-query/xverter — managed optional upstream release.
- **XboxDev contributors — nxdk**: original homebrew fixtures and kernel ABI reference. https://github.com/XboxDev/nxdk
- **Ryan Miceli and Doom**: Halo 2 HD research and hardware assistance. https://icode4.coffee/?p=738
- **Capstone contributors** (https://github.com/capstone-engine/capstone), **NumPy** (https://numpy.org/), **Pillow** (https://python-pillow.org/), **Qt for Python / PySide6** (https://doc.qt.io/qtforpython-6/), **PyInstaller** (https://pyinstaller.org/), **Unicorn** (https://www.unicorn-engine.org/), **Ghidra** (https://github.com/NationalSecurityAgency/ghidra): analysis, GUI, packaging and testing tools. Their respective upstream licenses apply. This acknowledgement is not a substitute for distribution license compliance.

Commercial Xbox executables and private firmware are not redistributed. Keep upstream notices and licenses intact; managed downloads retain upstream distribution terms. XBETune Suite's own generated patches remain separately attributed.

Guided overlay-only testing (Revision 111)
------------------------------------------
The default Create overlay action automatically selects expanded storage. The tool creates an exact 32 KiB RX/RW workspace at the original resolution, then one non-drawing test per presentation hook. Test the filename shown in a separate game copy and record the result directly on the current test screen. Only after all controls pass does the tool publish overlay-only.xbe in the session folder. Stop on failure. Keep overlay-test-session.json and all sidecars; no HD changes are applied. The final variant delays drawing for 120 hook entries, not a guarantee of GPU readiness. The separate legacy 64 KiB storage batch does not qualify this 32 KiB workspace.

Revision 124: Basic/Advanced → Create overlay → choose output folder once. The screen shows the exact next test file, progress, and direct game works/fails controls. The final test asks whether the overlay is visible. Unfinished standalone sessions resume automatically. More contains resume, technical details, restore, updates, and developer tools. The allocator-first sequence is automatic; no separate compatibility scan required. CLI --mode advanced --out DIRECTORY --reviewed prepares the same sequence; a .xbe argument uses its parent directory. No visible candidate is promised when the graphics contract cannot be qualified.
Revision 125 default: create the complete overlay XBE first, using the bundled Xploder workspace automatically. Test the visible overlay directly. Storage-only and individual hook controls are fallback diagnostics for a failed game boot, not mandatory prerequisites. An overlay that is missing while the game works is recorded separately. Old unfinished controls-first sessions promote the already prepared overlay on resume unless failure isolation has started. Never overwrite the original game.