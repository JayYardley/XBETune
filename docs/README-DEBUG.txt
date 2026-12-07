XBETune Suite - Windows x64 debug testing build
=========================================

1. Extract ALL files from XBETune-Debug-windows-x64.zip.
2. Open the XBETune-Debug folder and double-click XBETune-Debug.exe.
   Optional tools have their own ZIPs. Settings > Application updates installs
   or updates individual applications. Keep each application's folder intact.
3. Open your original complete game folder or supported disc image in Automatic game testing.
4. Confirm the hardware profile and test the original before testing generated outputs.
5. Record the result in the guided session. Preserve the original and working outputs.
6. Enable Advanced research tools in Settings only for diagnostics or experimental controls.

This is an unsigned TEST BUILD, not a verified production release. Windows may
show a SmartScreen warning for an unrecognized application. Only download from
the official JayYardley/XBETune GitHub repository.

Your KB is normally saved in %USERPROFILE%\.xbetune\xbetune-kb.json and its
accompanying SQLite file. Keep BOTH when backing up. Never replace original
commercial game files in place.

The portable CI package includes the pinned XbSymbolDatabase scanner and
XboxImageXploder helper. See TESTING.md for the current checklist and
BUILD-IDENTITY.json for the exact commit and development revision.
Hardware and emulator launch behavior is not verified by CI.
Revision 216: original-resolution FMV memory experiments precede HD when
supported. Play the same in-game movie and check gameplay before marking
success. Optional matched native diagnostics require compatible XBDM.
See TESTING.md for instructions. No measured RAM recovery is claimed.
Testing tools: use Download and install all missing tools in Settings. Verified downloads
are stored in tools beside the app, or in the per-user local tools folder if needed.
Use Import official download if HTTPS is unavailable. The packaged executable's
real download and cache-reuse test is required in CI. Private firmware is never downloaded.

Project: https://github.com/JayYardley/XBETune

Xbox HD Patcher definitions by Mulzoffh, integrated with permission.
https://github.com/mulzoffh/xbox-hd-patcher
See the Xbox HD Patcher workspace for original options, notes and attribution.

Report failed tests in Test Lab. Optional public submission is previewed first.
https://github.com/JayYardley/XBETune/issues?q=is%3Aissue+%22%5BTest+report%5D%22

Permanent acknowledgements
--------------------------
mulzoffh — for their extensive research with Xbox HD Patcher.
https://github.com/mulzoffh/xbox-hd-patcher
Grimdoomer — for their tool XboxImageXploder.
https://github.com/grimdoomer/XboxImageXploder
Original authorship remains with the respective creators.

Separately downloadable standalone tools:
- diag-overlay-patcher/diag-overlay-patcher.exe: separate overlay preparation.
- xbetune-ini-editor/xbetune-ini-editor.exe: edit existing XBETune Suite INI settings
  and save with a backup. No XBE edits.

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
