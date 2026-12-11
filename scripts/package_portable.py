"""Build/verify one portable archive without merging PyInstaller runtime trees."""
from __future__ import annotations

import argparse
from pathlib import Path, PurePosixPath
import stat
import zipfile
import json,hashlib,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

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
START = """XBETune Suite — portable Windows x64

Extract the entire ZIP into one folder. Keep the three application folders intact.
Choose the executable you need:
  XBETune-Debug/XBETune-Debug.exe                  Main automatic patcher
  diag-overlay-patcher/diag-overlay-patcher.exe    Standalone overlay patcher
  xbetune-ini-editor/xbetune-ini-editor.exe         Standalone INI editor

No Python installation or additional XBETune Suite download is required.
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

def split_package(dist):
    from xbetune.app_updates import APPS as NAMES,required,asset_name
    dist=Path(dist)
    original=json.loads((dist/"XBETune-Debug/BUILD-IDENTITY.json").read_text(encoding="utf-8"))
    result=[]
    for app in NAMES:
        folder=dist/app
        (folder/"BUILD-IDENTITY.json").write_text(json.dumps({**original,"application":app},indent=2)+"\n",encoding="utf-8")
        output=dist/asset_name(app);tmp=output.with_suffix(".tmp")
        try:
            with zipfile.ZipFile(tmp,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=5) as z:
                for f in sorted(folder.rglob("*")):
                    if f.is_symlink():raise ValueError("Unexpected symlink: "+str(f))
                    if f.is_file():z.write(f,f.relative_to(dist).as_posix())
            verify_single(tmp,app)
            tmp.replace(output);result.append(output)
        finally:tmp.unlink(missing_ok=True)
    return result

def verify_single(path,app):
    from xbetune.app_updates import safe_member,required
    with zipfile.ZipFile(path) as z:
        names=set();files=set()
        for i in z.infolist():
            p=safe_member(i,app);key=str(p).casefold()
            if key in names:raise ValueError("Duplicate archive entry")
            names.add(key)
            if not i.is_dir() and i.file_size:files.add("/".join(p.parts[1:]))
        if not required(app)<=files or not any(n.startswith("_internal/") for n in files):raise ValueError("Incomplete application archive")
        if z.testzip() is not None:raise ValueError("Corrupt application archive")
    return path

def release_index(dist,tag,commit):
    from xbetune.app_updates import APPS,asset_name,INDEX,digest,COMMIT,TAG
    if not COMMIT.fullmatch(commit) or not TAG.fullmatch(tag):raise ValueError("Invalid release identity")
    dist=Path(dist);rows={}
    for app in APPS:
        p=dist/asset_name(app);verify_single(p,app)
        with zipfile.ZipFile(p) as z:v=json.loads(z.read(app+"/BUILD-IDENTITY.json"))
        if v.get("application")!=app or v.get("commit")!=commit or v.get("build_origin")!="ci_checkout" or type(v.get("development_revision"))!=int or v["development_revision"]<=0:raise ValueError("Invalid CI build identity")
        rows[app]={"asset":p.name,"revision":v["development_revision"],"commit":commit,"size":p.stat().st_size,"sha256":digest(p)}
    out=dist/INDEX
    out.write_text(json.dumps({"schema":"xbetune-app-updates-v1","tag":tag,"applications":rows},indent=2)+"\n",encoding="utf-8")
    return out

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--dist", type=Path)
    group.add_argument("--verify", type=Path)
    group.add_argument("--split",type=Path)
    group.add_argument("--release-index",type=Path)
    parser.add_argument("--tag");parser.add_argument("--commit")
    args = parser.parse_args()
    if args.split:print(*split_package(args.split),sep="\n")
    elif args.release_index:print(release_index(args.release_index,args.tag,args.commit))
    else:print(package(args.dist) if args.dist else verify(args.verify))
