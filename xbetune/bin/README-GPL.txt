xbsym links the XbSymbolDatabase static library (GPL-2.0-or-later). The source of this helper is tools/xbsym.c;
the library is from https://github.com/Cxbx-Reloaded/XbSymbolDatabase (the zip you supplied). xbetune runs xbsym as a
separate process and does not link the library itself. If you redistribute xbsym, comply with the GPL (ship the
license and source offer). xbsym here is a linux_x64 build; rebuild per platform with tools/build_xbsym.sh
(Windows: `cl /O2 /I win_x64\include tools\xbsym.c win_x64\lib_static\libXbSymbolDatabase.lib` - untested).
