"""Managed portable tools from pinned official releases; no installer or elevation."""
from dataclasses import dataclass
from pathlib import Path,PurePosixPath
import hashlib,json,os,platform,re,shutil,stat,tempfile,urllib.request,urllib.parse,zipfile,sys,time,threading

@dataclass(frozen=True)
class Tool:
    name:str
    version:str
    url:str
    size:int
    sha256:str|None
    executables:tuple
    setting:str
    asset_api:str=""
    raw:bool=False

TOOLS={
 "xemu":Tool("xemu","0.8.139","https://github.com/xemu-project/xemu/releases/download/v0.8.139/xemu-0.8.139-windows-x86_64.zip",11420991,"fbb14dd7ea08120ca9ec99c955758786645af16a5058250553b3b7d7592e8701",("xemu.exe",),"xemu_path","https://api.github.com/repos/xemu-project/xemu/releases/assets/663870246"),
 "xdvdfs":Tool("xdvdfs","0.8.3","https://github.com/antangelo/xdvdfs/releases/download/v0.8.3/xdvdfs-windows-1cc850bf1b3487fad7ec7c9eed01d83e8fc75ba4.zip",1582072,"008b1b3a63f1ecb00d1ed51ab154053fd0f7c41c68e973455bbe77ab989a7cc5",("xdvdfs.exe","xdvdfs-cli.exe"),"xiso_packer","https://api.github.com/repos/antangelo/xdvdfs/releases/assets/206066543"),
 "xverter":Tool("xverter","1.5.0","https://github.com/blank-query/xverter/releases/download/v1.5.0/xverter.exe",18328115,"4c265ae57a473a6f70b2166b18ed02a60f49da1036c73453cb35b1abc23bccdd",("xverter.exe",),"xverter_path","https://api.github.com/repos/blank-query/xverter/releases/assets/585876781",True),
}
def supported():return platform.system()=="Windows" and platform.machine().lower() in ("amd64","x86_64")
def portable_root():
    base=Path(sys.executable).resolve().parent if getattr(sys,"frozen",False) else Path(__file__).resolve().parent.parent
    return base/"tools"

def fallback_root():
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()/".xbetune")/"XBETune"/"tools"

def roots():
    # Managed app versions must share a persistent download cache rather
    # than downloading the same external tools for each update.
    from .app_updates import root_dir,legacy_tools
    portable=portable_root();fallback=fallback_root()
    preferred=(fallback,portable) if root_dir().resolve() in portable.resolve().parents else (portable,fallback)
    return tuple(dict.fromkeys((*preferred,*legacy_tools())))

def install_root():
    errors=[]
    for root in roots():
        try:
            root.mkdir(parents=True,exist_ok=True)
            with tempfile.TemporaryFile(dir=root):pass
            return root
        except OSError as exc:errors.append(str(exc))
    raise ValueError("No writable tools folder: "+"; ".join(errors))

def file_sha(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):h.update(block)
    return h.hexdigest()

def installed(key,root=None):
    tool=TOOLS[key]
    if root is None:
        for candidate in roots():
            result=installed(key,candidate)
            if result:return result
        return ""
    root=Path(root)
    for folder in sorted(root.glob(tool.name+"-"+tool.version+"-*")):
        try:
            meta=json.loads((folder/"xbetune-tool.json").read_text(encoding="utf-8"))
            if meta.get("source")!=tool.url or meta.get("version")!=tool.version:continue
            exe=(folder/meta["executable"]).resolve()
            if folder.resolve() not in exe.parents or exe.name.lower() not in tool.executables:continue
            if not exe.is_file() or file_sha(exe)!=meta["executable_sha256"]:continue
            if tool.sha256 and meta.get("sha256")!=tool.sha256:continue
            return str(exe)
        except (OSError,ValueError,KeyError,TypeError):continue
    return ""

def archive_name(tool):
    return tool.name+"-"+tool.version+(".exe" if tool.raw else ".zip")

def unpack(archive,dest,tool,stopped=lambda:False):
    seen=set();total=0;found=[]
    with zipfile.ZipFile(archive) as z:
        if len(z.infolist())>2048:raise ValueError("Unexpected archive file count")
        for info in z.infolist():
            if stopped():raise ValueError("Tool extraction cancelled")
            p=PurePosixPath(info.filename.replace("\\","/"))
            if p.is_absolute() or not p.parts or any(q in ("..",".") or ":" in q or q.rstrip(" .")!=q or re.fullmatch(r"(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?",q,re.I) for q in p.parts):raise ValueError("Unsafe archive path")
            key=str(p).casefold()
            if key in seen:raise ValueError("Duplicate archive path")
            seen.add(key)
            if stat.S_ISLNK(info.external_attr>>16):raise ValueError("Archive links not supported")
            total+=info.file_size
            if total>256*1024*1024:raise ValueError("Archive exceeds extraction limit")
            out=dest.joinpath(*p.parts)
            if info.is_dir():out.mkdir(parents=True,exist_ok=True);continue
            out.parent.mkdir(parents=True,exist_ok=True)
            with z.open(info) as src,out.open("xb") as target:
                while True:
                    if stopped():raise ValueError("Tool extraction cancelled")
                    data=src.read(256*1024)
                    if not data:break
                    target.write(data)
            if out.name.lower() in tool.executables:found.append(out)
    if not found:raise ValueError("Archive did not contain the expected executable")
    found.sort(key=lambda p:(tool.executables.index(p.name.lower()),len(p.parts),str(p)))
    with found[0].open("rb") as f:
        if f.read(2)!=b"MZ":raise ValueError("Expected Windows executable")
    return found[0]
def verified_archive(path,tool):
    return path.is_file() and path.stat().st_size==tool.size and (not tool.sha256 or file_sha(path)==tool.sha256)

DOWNLOAD_TIMEOUT=120
INSTALL_LOCKS={key:threading.Lock() for key in TOOLS}

def install(key,progress=lambda *_:None,root=None,opener=None,stopped=lambda:False,local_archive=None,stage=lambda *_:None):
    lock=INSTALL_LOCKS[key]
    if not lock.acquire(blocking=False):raise ValueError("A previous installation of "+key+" is still finishing. Retry shortly.")
    try:return _install(key,progress,root,opener,stopped,local_archive,stage)
    finally:lock.release()

def _install(key,progress,root,opener,stopped,local_archive,stage):
    if stopped():raise ValueError("Tool installation cancelled")
    if not supported():raise ValueError("Automatic tool installation supports Windows x64.")
    tool=TOOLS[key]
    existing=installed(key,root)
    if existing and local_archive is None:
        stage("Reusing verified installation");progress(tool.size,tool.size);return existing
    root=Path(root or install_root()).resolve()
    try:root.mkdir(parents=True,exist_ok=True)
    except OSError as exc:raise ValueError("Tools folder is not writable: "+str(root)) from exc
    downloads=root/"downloads";downloads.mkdir(exist_ok=True)
    archive=downloads/archive_name(tool)
    if archive.exists() and not verified_archive(archive,tool):archive.unlink()
    if local_archive is not None or not archive.exists():
        fd,name=tempfile.mkstemp(prefix=archive.name+".",suffix=".part",dir=downloads)
        os.close(fd);part=Path(name)
        try:
            if local_archive is not None:
                local=Path(local_archive)
                if not verified_archive(local,tool):raise ValueError("Selected file does not match the pinned official release (size or SHA-256).")
                stage("Importing verified official archive")
                if stopped():raise ValueError("Tool installation cancelled")
                shutil.copyfile(local,part)
            else:
                from .release_download import download
                api=tool.asset_api
                if api and opener is None:api+="?download="+str(time.time_ns())
                stage("Downloading "+tool.name)
                try:
                    download([tool.url,api],part,limit=tool.size,verify=lambda p:verified_archive(p,tool),
                             progress=progress,stopped=stopped,opener=opener,stage=lambda method:stage("Downloading "+tool.name+" via "+method),
                             deadline=time.monotonic()+DOWNLOAD_TIMEOUT,attempt_seconds=60,idle_seconds=15,prefer_system=True)
                except ValueError as exc:
                    raise ValueError("Could not download "+tool.name+": "+str(exc)) from exc
            if stopped() or not verified_archive(part,tool):raise ValueError("Installation cancelled or archive identity changed")
            os.replace(part,archive)
        finally:part.unlink(missing_ok=True)
    if stopped():raise ValueError("Tool installation cancelled")
    stage("Extracting and verifying "+tool.name)
    final=Path(tempfile.mkdtemp(prefix=tool.name+"-"+tool.version+"-",dir=root))
    try:
        actual=file_sha(archive)
        if tool.raw:
            exe=final/tool.executables[0];shutil.copyfile(archive,exe)
            with exe.open("rb") as f:
                if f.read(2)!=b"MZ":raise ValueError("Expected Windows executable")
        else:exe=unpack(archive,final,tool,stopped)
        if stopped():raise ValueError("Tool installation cancelled")
        if not verified_archive(archive,tool):raise ValueError("Archive changed during installation")
        meta={"source":tool.url,"version":tool.version,"sha256":actual,
              "published_checksum_verified":bool(tool.sha256),"executable":exe.relative_to(final).as_posix(),"executable_sha256":file_sha(exe)}
        if stopped():raise ValueError("Tool installation cancelled")
        (final/"xbetune-tool.json").write_text(json.dumps(meta,indent=2),encoding="utf-8")
        progress(tool.size,tool.size);stage("Installed "+tool.name)
        return str(exe)
    except Exception:
        shutil.rmtree(final,ignore_errors=True);raise

def ensure(key,progress=lambda *_:None,stopped=lambda:False,root=None,stage=lambda *_:None):
    return install(key,progress,root=root,stopped=stopped,stage=stage)
