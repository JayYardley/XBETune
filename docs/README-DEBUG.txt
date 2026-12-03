XBETune v0.6.2 - Windows x64 Debug Build
=========================================

1. Extract ALL files from XBETune-Debug-windows-x64.zip.
2. Open the XBETune-Debug folder and double-click XBETune-Debug.exe.
3. Open a COPY of your game's default.xbe, run Analysis, and review findings.
4. Before saving a test patch, review the byte changes and hardware/RAM warnings.
5. Test patched XBEs in xemu or on an Original Xbox before recording "Works".

This is an unsigned TEST BUILD, not a verified production release. Windows may
show a SmartScreen warning for an unrecognized application. Only download from
the official TroJanVirus/XBETune GitHub repository.

Your KB is normally saved in %USERPROFILE%\.xbetune\xbetune-kb.json and its
accompanying SQLite file. Keep BOTH when backing up. Never replace original
commercial game files in place.

The optional XbSymbolDatabase helper is not yet included in this debug build;
XBETune continues to perform its built-in XBE/disassembly and D3D scans without
that external helper. Hardware and emulator launch behavior is not verified by CI.

Project: https://github.com/TroJanVirus/XBETune

Xbox HD Patcher definitions by mulzoffh, integrated with permission.
https://github.com/mulzoffh/xbox-hd-patcher
See the Xbox HD Patcher workspace for original options, notes and attribution.
