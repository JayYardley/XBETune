"""Managed portable tools from pinned official releases; no installer or elevation."""
from dataclasses import dataclass
from pathlib import Path,PurePosixPath
import hashlib,json,os,platform,re,shutil,stat,tempfile,urllib.request,urllib.parse,zipfile,sys,time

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
 "xdvdfs":Tool("xdvdfs","0.8.3","https://github.com/antangelo/xdvdfs/releases/download/v0.8.3/xdvdfs-windows-1cc850bf1b3487fad7ec7c9eed01d83e8fc75ba4.zip",1582072,None,("xdvdfs.exe","xdvdfs-cli.exe"),"xiso_packer","https://api.github.com/repos/antangelo/xdvdfs/releases/assets/206066543"),
 "xverter":Tool("xverter","1.5.0","https://github.com/blank-query/xverter/releases/download/v1.5.0/xverter.exe",18328115,"4c265ae57a473a6f70b2166b18ed02a60f49da1036c73453cb35b1abc23bccdd",("xverter.exe",),"xverter_path","https://api.github.com/repos/blank-query/xverter/releases/assets/585876781",True),
}
def supported():return platform.system()=="Windows" and platform.machine().lower() in ("amd64","x86_64")
def install_root():
    base=Path(sys.executable).resolve().parent if getattr(sys,"frozen",False) else Path(__file__).resolve().parent.parent
    return base/"tools"

def file_sha(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):h.update(block)
    return h.hexdigest()

def installed(key,root=None):
    tool=TOOLS[key];root=Path(root or install_root())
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

def unpack(archive,dest,tool):
    seen=set();total=0;found=[]
    with zipfile.ZipFile(archive) as z:
        if len(z.infolist())>2048:raise ValueError("Unexpected archive file count")
        for info in z.infolist():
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
            with z.open(info) as src,out.open("xb") as target:shutil.copyfileobj(src,target)
            if out.name.lower() in tool.executables:found.append(out)
    if not found:raise ValueError("Archive did not contain the expected executable")
    found.sort(key=lambda p:(tool.executables.index(p.name.lower()),len(p.parts),str(p)))
    with found[0].open("rb") as f:
        if f.read(2)!=b"MZ":raise ValueError("Expected Windows executable")
    return found[0]
def install(key,progress=lambda *_:None,root=None,opener=None,stopped=lambda:False):
    if not supported():raise ValueError("Automatic tool installation supports Windows x64.")
    tool=TOOLS[key];root=Path(root or install_root()).resolve()
    try:root.mkdir(parents=True,exist_ok=True)
    except OSError as exc:raise ValueError("Tools folder is not writable. Extract XBETune into a writable folder: "+str(root)) from exc
    existing=installed(key,root)
    if existing:return existing
    downloads=root/"downloads";downloads.mkdir(exist_ok=True)
    archive=downloads/archive_name(tool)
    def verified(path):
        return path.is_file() and path.stat().st_size==tool.size and (not tool.sha256 or file_sha(path)==tool.sha256)
    if archive.exists() and not verified(archive):archive.unlink()
    if not archive.exists():
        errors=[]
        for url in filter(None,[tool.url,tool.asset_api,tool.url]):
            if stopped():raise ValueError("Tool download cancelled")
            fd,name=tempfile.mkstemp(prefix=archive.name+".",suffix=".part",dir=downloads)
            os.close(fd);part=Path(name)
            try:
                headers={"User-Agent":"XBETune portable tool manager","Accept":"application/octet-stream","Cache-Control":"no-cache"}
                if url==tool.asset_api and opener is None:url+="?download="+str(time.time_ns())
                request=urllib.request.Request(url,headers=headers)
                count=0;deadline=time.monotonic()+180
                with (opener or urllib.request.urlopen)(request,timeout=25) as response,part.open("wb") as f:
                    target=urllib.parse.urlparse(response.geturl())
                    if target.scheme!="https" or not (target.hostname in ("github.com","api.github.com") or (target.hostname or "").endswith(".githubusercontent.com")):raise ValueError("Unexpected release download host")
                    while True:
                        if stopped():raise ValueError("Tool download cancelled")
                        if time.monotonic()>deadline:raise ValueError("Download timed out")
                        data=response.read(256*1024)
                        if not data:break
                        count+=len(data)
                        if count>tool.size:raise ValueError("Download exceeds official asset size")
                        f.write(data);progress(count,tool.size)
                if not verified(part):raise ValueError("Downloaded size or published SHA-256 does not match")
                os.replace(part,archive);break
            except Exception as exc:
                errors.append(str(exc))
                if stopped():raise
            finally:part.unlink(missing_ok=True)
        else:raise ValueError("Could not download "+tool.name+" from its official release: "+"; ".join(errors))
    if stopped():raise ValueError("Tool installation cancelled")
    final=Path(tempfile.mkdtemp(prefix=tool.name+"-"+tool.version+"-",dir=root))
    try:
        actual=file_sha(archive)
        if tool.raw:
            exe=final/tool.executables[0];shutil.copyfile(archive,exe)
            with exe.open("rb") as f:
                if f.read(2)!=b"MZ":raise ValueError("Expected Windows executable")
        else:exe=unpack(archive,final,tool)
        (final/"xbetune-tool.json").write_text(json.dumps({"source":tool.url,"version":tool.version,"sha256":actual,"published_checksum_verified":bool(tool.sha256),"executable":exe.relative_to(final).as_posix(),"executable_sha256":file_sha(exe)},indent=2),encoding="utf-8")
        return str(exe)
    except Exception:
        shutil.rmtree(final,ignore_errors=True)
        archive.unlink(missing_ok=True);raise

def ensure(key,progress=lambda *_:None,stopped=lambda:False,root=None):
    return installed(key,root) or install(key,progress,root=root,stopped=stopped)
