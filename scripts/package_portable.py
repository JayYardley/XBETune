"""Build/verify one portable archive without merging PyInstaller runtime trees."""
from __future__ import annotations

import argparse
from pathlib import Path, PurePosixPath
import stat
import zipfile

ARCHIVE = "XBETune-Debug-windows-x64.zip"
APPS = ("XBETune-Debug", "diag-overlay-patcher", "xbetune-ini-editor")
REQUIRED = {
    *(f"{name}/{name}.exe" for name in APPS),
    *(f"{name}/THIRD-PARTY-NOTICES.md" for name in APPS),
    *(f"{name}/tools/XboxImageXploder/XboxImageXploder.exe" for name in APPS[:2]),
    *(f"{name}/tools/XbSymbolDatabase/xbsym.exe" for name in APPS[:2]),
    "XBETune-Debug/BUILD-IDENTITY.json",
    "XBETune-Debug/README-DEBUG.txt",
    "XBETune-Debug/TESTING.md",
    "diag-overlay-patcher/README.txt",
    "xbetune-ini-editor/README.txt",
    "START-HERE.txt",
}
START = """XBETune portable Windows x64 suite

Extract the entire ZIP into one folder. Keep the three application folders intact.
Choose the executable you need:
  XBETune-Debug/XBETune-Debug.exe                  Main automatic patcher
  diag-overlay-patcher/diag-overlay-patcher.exe    Standalone overlay patcher
  xbetune-ini-editor/xbetune-ini-editor.exe         Standalone INI editor

No Python installation or additional XBETune download is required.
Optional external emulator/disc tools retain their normal setup.
See XBETune-Debug/README-DEBUG.txt and BUILD-IDENTITY.json.
Unsigned test build: preserve originals and verify on your own hardware.
"""

def verify(path):
    with zipfile.ZipFile(path) as archive:
        files = {}
        seen = set()
        for entry in archive.infolist():
            name = entry.filename
            p = PurePosixPath(name)
            if (p.is_absolute() or "\\" in name or ":" in name or ".." in p.parts
                or not p.parts or p.parts[0] not in (*APPS, "START-HERE.txt")
                or name.casefold() in seen or stat.S_ISLNK(entry.external_attr >> 16)):
                raise ValueError("Unsafe or duplicate archive entry: " + name)
            seen.add(name.casefold())
            if not entry.is_dir():
                files[name] = entry.file_size
        missing = sorted(name for name in REQUIRED if not files.get(name))
        if missing:
            raise ValueError("Missing or empty required files: " + ", ".join(missing))
        for app in APPS:
            if not any(name.startswith(app + "/_internal/") and size for name, size in files.items()):
                raise ValueError("Missing private runtime: " + app)
        if archive.testzip() is not None:
            raise ValueError("Corrupt archive")
    return path

def package(dist):
    dist = Path(dist)
    output = dist / ARCHIVE
    temporary = dist / (ARCHIVE + ".tmp")
    try:
        with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=5) as archive:
            for app in APPS:
                folder = dist / app
                if not folder.is_dir() or folder.is_symlink():
                    raise ValueError("Missing app directory: " + app)
                for path in sorted(folder.rglob("*")):
                    if path.is_symlink():
                        raise ValueError("Unexpected symlink: " + str(path))
                    if path.is_file():
                        archive.write(path, path.relative_to(dist).as_posix())
            archive.writestr("START-HERE.txt", START)
        verify(temporary)
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    return output

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--dist", type=Path)
    group.add_argument("--verify", type=Path)
    args = parser.parse_args()
    print(package(args.dist) if args.dist else verify(args.verify))
