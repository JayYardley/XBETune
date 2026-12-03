"""Opt-in installation of pinned official Windows x64 releases; no automatic execution."""
from dataclasses import dataclass
from pathlib import Path,PurePosixPath
import hashlib,json,os,platform,re,shutil,stat,tempfile,urllib.request,urllib.parse,zipfile

@dataclass(frozen=True)
class Tool:
    name:str
    version:str
    url:str
    size:int
    sha256:str|None
    executables:tuple
    setting:str

TOOLS={
 "xemu":Tool("xemu","0.8.139","https://github.com/xemu-project/xemu/releases/download/v0.8.139/xemu-0.8.139-windows-x86_64.zip",11420991,"fbb14dd7ea08120ca9ec99c955758786645af16a5058250553b3b7d7592e8701",("xemu.exe",),"xemu_path"),
 "xdvdfs":Tool("xdvdfs","0.8.3","https://github.com/antangelo/xdvdfs/releases/download/v0.8.3/xdvdfs-windows-1cc850bf1b3487fad7ec7c9eed01d83e8fc75ba4.zip",1582072,None,("xdvdfs.exe","xdvdfs-cli.exe"),"xiso_packer"),
}
def supported():return platform.system()=="Windows" and platform.machine().lower() in ("amd64","x86_64")
def install_root():return Path(os.environ.get("LOCALAPPDATA",str(Path.home()/".local"/"share")))/"XBETune"/"tools"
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
    if len(found)!=1:raise ValueError("Archive did not contain exactly one expected executable")
    with found[0].open("rb") as f:
        if f.read(2)!=b"MZ":raise ValueError("Expected Windows executable")
    return found[0]
def install(key,progress=lambda *_:None,root=None,opener=None):
    if not supported():raise ValueError("Managed downloads support Windows x64; browse for installed tools on other platforms")
    tool=TOOLS[key];root=Path(root or install_root());root.mkdir(parents=True,exist_ok=True)
    final=Path(tempfile.mkdtemp(prefix=tool.name+"-"+tool.version+"-",dir=root))
    try:
        with tempfile.TemporaryDirectory(prefix="xbetune-download-") as td:
            archive=Path(td)/"package.zip";digest=hashlib.sha256();count=0
            request=urllib.request.Request(tool.url,headers={"User-Agent":"XBETune tool manager"})
            with (opener or urllib.request.urlopen)(request,timeout=30) as response,archive.open("xb") as f:
                target=urllib.parse.urlparse(response.geturl())
                if target.scheme!="https" or not (target.hostname=="github.com" or (target.hostname or "").endswith(".githubusercontent.com")):raise ValueError("Unexpected release download host")
                while True:
                    data=response.read(256*1024)
                    if not data:break
                    count+=len(data)
                    if count>tool.size:raise ValueError("Download exceeds official asset size")
                    digest.update(data);f.write(data);progress(count,tool.size)
            if count!=tool.size:raise ValueError("Incomplete release download")
            actual=digest.hexdigest()
            if tool.sha256 and actual!=tool.sha256:raise ValueError("Official SHA-256 mismatch")
            exe=unpack(archive,final,tool)
            (final/"xbetune-tool.json").write_text(json.dumps({"source":tool.url,"version":tool.version,"sha256":actual,"published_checksum_verified":bool(tool.sha256)},indent=2),encoding="utf-8")
            return str(exe)
    except Exception:
        shutil.rmtree(final,ignore_errors=True);raise
