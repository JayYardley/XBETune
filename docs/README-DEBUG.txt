XBETune Suite - Windows x64 debug testing build
=========================================

Revision 217 - guided preparation and observed testing
------------------------------------------------------
The main window follows Choose game > Prepare > Test > Results. These labels
show where you are in the session; they do not certify that a game has passed.

1. Extract ALL files from XBETune-Debug-windows-x64.zip.
2. Open the XBETune-Debug folder and double-click XBETune-Debug.exe.
   Optional tools have their own ZIPs. Settings > Update now installs
   or updates individual applications. Keep each application's folder intact.
3. Select Choose game folder... or Choose a disc image or XBE... in Automatic
   game testing. A complete original game folder or supported disc image gives
   the best starting point. A loose XBE may lack files needed to play.
4. Confirm your actual Xbox or emulator setup; leave uncertain details unknown.
   Use Confirm target Xbox... when requested. In Test setup, choose how to test
   and whether you want optional on-screen diagnostics.
5. Select Check my game. This analyses the available files and prepares supported
   changes. Local analysis does not establish that the original booted or played.
   Original-resolution memory and performance preparation comes before HD.
6. When a test is ready, select Send to Xbox... or Open files to copy... and
   follow the displayed destination and launch instructions. Preserve the
   original files and keep the supplied XBE and INI together. xemu tests instead
   offer Launch test in xemu and Open test image location.
7. Play, then record what happened. Expand the checklist and tick only the checks
   you tried. Select The checks I tried worked or I found a problem for an
   observed result. Use Finish testing later if you have not finished: it saves
   the pending test without marking it passed, failed or skipped.
8. Review the saved results and keep working outputs. Results saved means the
   report is retained, not that every scene or test passed. Technical details
   and activity contains the preparation notes. Session options > Share results
   (optional)... lets you review a public report; sharing is manual.

Preparation and testing limits
------------------------------
An incomplete test package must finish preparation before you can report its
gameplay result. Missing measurements remain unknown; a prepared patch, FTP
transfer, screenshot or checklist tick is not evidence of a successful test.
Compare with the unmodified original under the same conditions where possible.
Untested gameplay, videos, transitions and executable members remain unverified.

Manual Xbox testing is available now. This desktop screen does not establish a
live XBETune Companion network session. FTP, an overlay and legacy debugger
indicators do not establish that connection. Settings > XBETune Companion
status... explains the current limitation. On the hardware diagnostic page,
Report gameplay and continue records your observation; I haven't finished
testing yet saves for later without recording a result.

Settings > How to test... offers automatic xemu, manual xemu and physical Xbox
paths. xemu is optional. Its automatic experimental environment downloads OXOS
and a public test HDD; custom BIOS/MCPX setup is available for comparison.
Emulator observations do not verify physical Xbox compatibility. Settings >
Advanced tools contains optional diagnostics, emulator setup and expert tools.
Missing telemetry does not justify an unmeasured memory or performance claim.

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

Historical revision 216 - FMV memory-first testing
--------------------------------------------------
Original-resolution FMV memory experiments precede HD when
supported. Play the same in-game movie and check gameplay before marking
the tested checks as working. Optional matched native diagnostics require compatible XBDM.
See TESTING.md for instructions. No measured RAM recovery is claimed.

Optional tools
---------------
Testing tools: open Settings > Advanced tools > Extra tools | Xemu and ISO
support, then Download and install all missing tools. Verified downloads are
stored in tools beside the app, or in the per-user local tools folder if needed.
Use Import official download... if HTTPS is unavailable. The packaged executable's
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
- **xemu project / Matt Borgerson (mborgerson) and contributors**: Copyright-Free Xbox HDD Image, supplied automatically for managed emulator testing. https://github.com/xemu-project/xemu-hdd-image — official releases: https://github.com/xemu-project/xemu-hdd-image/releases. Retain upstream notices; this public HDD is separate from private BIOS/MCPX firmware.
- **antangelo and contributors — xdvdfs**: extraction and XISO packaging. https://github.com/antangelo/xdvdfs — managed optional upstream release.
- **blank-query and contributors — xverter**: CCI conversion. https://github.com/blank-query/xverter — managed optional upstream release.
- **XboxDev contributors — nxdk**: original homebrew fixtures and kernel ABI reference. https://github.com/XboxDev/nxdk
- **Ryan Miceli and Doom**: Halo 2 HD research and hardware assistance. https://icode4.coffee/?p=738
- **Capstone contributors** (https://github.com/capstone-engine/capstone), **NumPy** (https://numpy.org/), **Pillow** (https://python-pillow.org/), **Qt for Python / PySide6** (https://doc.qt.io/qtforpython-6/), **PyInstaller** (https://pyinstaller.org/), **Unicorn** (https://www.unicorn-engine.org/), **Ghidra** (https://github.com/NationalSecurityAgency/ghidra): analysis, GUI, packaging and testing tools. Their respective upstream licenses apply. This acknowledgement is not a substitute for distribution license compliance.

Commercial Xbox executables and private firmware are not redistributed. Keep upstream notices and licenses intact; managed downloads retain upstream distribution terms. XBETune Suite's own generated patches remain separately attributed.
