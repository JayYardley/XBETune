XBETune Suite INI Editor — provisional standalone utility

Extract the entire archive and launch xbetune-ini-editor.exe.
Drop an existing xbetune.ini (or numbered variant) onto the window,
or choose Open INI. Select an XBE, choose a preset or adjust actual CPU,
RAM, GPU and timing policy. Apply to every XBE if desired. Save changes
creates a numbered backup automatically. Save copy keeps the baked
filename and writes to a different folder. No XBE is modified.
Unknown sections, metadata and comments are retained. Only existing
supported hardware fields and standalone diagnostic probe enabled values
are editable. Static patches do not gain runtime behavior from INI edits.
Changing an existing test INI invalidates its recorded configuration hash;
use a deployed game copy or a new configuration-specific test instead.
No clock changes are performed. Offline tests only; do not use experimental
timing patches on Insignia/public multiplayer.

The format is provisional. Dashboard integration will be designed later.
Project: https://github.com/JayYardley/XBETune
Acknowledgements: Mulzoffh (Xbox HD Patcher), Grimdoomer (XboxImageXploder).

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
