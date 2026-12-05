"""Official release-channel updates, staged beside rather than over running apps.

Only the selected application is downloaded. No admin access, shell scripts,
firmware, or deletion of previous installs. TLS plus release SHA-256 and
identity validation; this is not an Authenticode signature.
"""
from __future__ import annotations
from pathlib import Path,PurePosixPath
import hashlib,json,os,re,shutil,stat,subprocess,sys,tempfile,zipfile,time,threading,queue
from contextlib import contextmanager
from .process_utils import quiet_process_kwargs
from .release_download import download,digest

REPO="JayYardley/XBETune"
API="https://api.github.com/repos/"+REPO
BASE="https://github.com/"+REPO+"/releases/download/"
APPS={"XBETune-Debug":"XBETune","diag-overlay-patcher":"Diagnostic overlay patcher","xbetune-ini-editor":"INI editor"}
INDEX="XBETune-updates.json"
MAX_ZIP=1024**3
MAX_EXPANDED=2*1024**3
SHA=re.compile(r"[a-f0-9]{64}")
COMMIT=re.compile(r"[a-f0-9]{40}")
TAG=re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+-(?:debug\.[0-9]+|beta\.[0-9]+(?:\.[0-9]+)?)")
def asset_name(app):
    if app not in APPS:raise ValueError("Unknown application")
    return app+"-windows-x64.zip"
def required(app):
    if app not in APPS:raise ValueError("Unknown application")
    rows={app+".exe","BUILD-IDENTITY.json","THIRD-PARTY-NOTICES.md"}
    if app=="XBETune-Debug":rows.update(("README-DEBUG.txt","TESTING.md"))
    else:rows.add("README.txt")
    if app!="xbetune-ini-editor":rows.update(("tools/XboxImageXploder/XboxImageXploder.exe","tools/XbSymbolDatabase/xbsym.exe"))
    return rows
def root_dir():
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()/".xbetune")/"XBETune"/"applications"
def read_json(path,limit=1024*1024):
    p=Path(path)
    if p.stat().st_size>limit:raise ValueError("Oversized update metadata")
    return json.loads(p.read_text(encoding="utf-8"))
def identity(folder,app):
    v=read_json(Path(folder)/"BUILD-IDENTITY.json",65536)
    if (not isinstance(v,dict) or v.get("schema")!="xbetune-build-identity-v1"
        or v.get("application")!=app or type(v.get("development_revision"))!=int
        or not 0<v["development_revision"]<10000000 or not COMMIT.fullmatch(str(v.get("commit","")))
        or v.get("build_origin")!="ci_checkout"):
        raise ValueError("Application build identity differs")
    return v
def current_revision(app):
    from .revision import DEVELOPMENT_REVISION
    if getattr(sys,"frozen",False) and Path(sys.executable).stem==app:
        try:return identity(Path(sys.executable).parent,app)["development_revision"]
        except (ValueError,OSError,KeyError):pass
    return DEVELOPMENT_REVISION
def asset(release,name):
    rows=[x for x in release.get("assets",[]) if x.get("name")==name and x.get("state")=="uploaded"]
    if len(rows)!=1:raise ValueError("Release asset missing: "+name)
    a=rows[0];size=a.get("size");aid=a.get("id");tag=release["tag_name"]
    if (type(size)!=int or not 0<size<=MAX_ZIP or type(aid)!=int or aid<=0
        or not TAG.fullmatch(tag) or a.get("browser_download_url")!=BASE+tag+"/"+name):
        raise ValueError("Unexpected official release asset")
    d=a.get("digest")
    if d is not None and not re.fullmatch(r"sha256:[a-f0-9]{64}",d):raise ValueError("Unsupported release digest")
    return a
def get_asset(release,name,path,*,sha=None,progress=lambda *_:None,stopped=lambda:False,opener=None,deadline=None,attempt_seconds=None,stage=lambda *_:None):
    a=asset(release,name);size=a["size"];published=a.get("digest")
    if sha is not None and (not SHA.fullmatch(sha) or published and published!="sha256:"+sha):
        raise ValueError("Release checksum mismatch")
    expected=sha or (published[7:] if published else None)
    download([a["browser_download_url"],API+"/releases/assets/"+str(a["id"])],path,limit=size,
             verify=lambda p:p.stat().st_size==size and (expected is None or digest(p)==expected),
             progress=progress,stopped=stopped,opener=opener,deadline=deadline,attempt_seconds=attempt_seconds,stage=stage)
def validate_index(v,release):
    if (not isinstance(v,dict) or v.get("schema")!="xbetune-app-updates-v1"
        or v.get("tag")!=release.get("tag_name") or not isinstance(v.get("applications"),dict)
        or set(v["applications"])!=set(APPS)):raise ValueError("Invalid update index")
    result={}
    for app,row in v["applications"].items():
        if (not isinstance(row,dict) or row.get("asset")!=asset_name(app) or type(row.get("revision"))!=int
            or not 0<row["revision"]<10000000 or not COMMIT.fullmatch(str(row.get("commit","")))
            or not SHA.fullmatch(str(row.get("sha256","")))):
            raise ValueError("Invalid application update identity")
        a=asset(release,row["asset"])
        if row.get("size")!=a["size"] or a.get("digest") and a["digest"]!="sha256:"+row["sha256"]:
            raise ValueError("Update index and official asset differ")
        result[app]=dict(row)
    return result
CHECK_TIMEOUT=35

def _check(*,stopped,opener,deadline,stage):
    with tempfile.TemporaryDirectory(prefix="xbetune-update-check-") as tmp:
        p=Path(tmp)/"releases.json"
        download([API+"/releases?per_page=30"],p,limit=8*1024*1024,verify=lambda p:p.stat().st_size>0,
                 stopped=stopped,opener=opener,accept="application/json",deadline=deadline,attempt_seconds=8,stage=lambda method:stage("Checking release list ("+method+")…"))
        rows=read_json(p,8*1024*1024)
        if not isinstance(rows,list):raise ValueError("Unexpected release response")
        # GitHub /latest excludes prereleases; only published releases with
        # our dedicated per-application index are eligible.
        for r in rows:
            if stopped():raise ValueError("Update check cancelled")
            if not isinstance(r,dict) or r.get("draft") is not False or not r.get("published_at") or not TAG.fullmatch(str(r.get("tag_name",""))):continue
            if not any(a.get("name")==INDEX for a in r.get("assets",[]) if isinstance(a,dict)):continue
            get_asset(r,INDEX,p,stopped=stopped,opener=opener,deadline=deadline,attempt_seconds=8,stage=lambda method:stage("Checking update index ("+method+")…"))
            return r,validate_index(read_json(p),r)
        raise ValueError("No published release with independent application updates yet")
def check(*,stopped=lambda:False,opener=None,stage=lambda *_:None,timeout=CHECK_TIMEOUT):
    """Bound the caller even when DNS/proxy resolution ignores socket timeouts.
    The worker only owns temporary release metadata; it cannot install anything.
    After cancellation it is detached and cannot publish a late result.
    """
    if not 0<timeout<=CHECK_TIMEOUT:raise ValueError("Invalid release check timeout")
    deadline=time.monotonic()+timeout;cancel=threading.Event();events=queue.Queue(maxsize=32)
    def publish(kind,value):
        if cancel.is_set():return
        try:events.put_nowait((kind,value))
        except queue.Full:pass
    def run():
        try:result=_check(stopped=cancel.is_set,opener=opener,deadline=deadline,stage=lambda v:publish("stage",v))
        except Exception as exc:publish("error",exc)
        else:publish("result",result)
    thread=threading.Thread(target=run,name="xbetune-release-check",daemon=True);thread.start()
    try:
        while True:
            if stopped():raise ValueError("Update check cancelled")
            remaining=deadline-time.monotonic()
            if remaining<=0:raise ValueError("Update check timed out. Check your connection or download from the official GitHub releases page.")
            try:kind,value=events.get(timeout=min(.1,remaining))
            except queue.Empty:continue
            if kind=="stage":stage(value)
            elif kind=="error":raise value
            elif kind=="result":return value
    finally:cancel.set()

def safe_member(info,app):
    name=info.filename;p=PurePosixPath(name)
    if (p.is_absolute() or not p.parts or p.parts[0]!=app or "\\" in name or ":" in name
        or any(q in (".","..") or q.rstrip(" .")!=q or re.fullmatch(r"(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?",q,re.I) for q in p.parts)
        or stat.S_ISLNK(info.external_attr>>16) or len(name)>240):
        raise ValueError("Unsafe update archive path")
    return p
def unpack(path,dest,app,record,stopped=lambda:False):
    dest=Path(dest);seen=set();total=0;files=set()
    with zipfile.ZipFile(path) as z:
        if len(z.infolist())>50000:raise ValueError("Too many update files")
        for i in z.infolist():
            if stopped():raise ValueError("Update cancelled")
            p=safe_member(i,app);key=str(p).casefold()
            if key in seen:raise ValueError("Duplicate update archive path")
            seen.add(key);total+=i.file_size
            if total>MAX_EXPANDED:raise ValueError("Update exceeds extraction budget")
            target=dest.joinpath(*p.parts)
            if i.is_dir():target.mkdir(parents=True,exist_ok=True);continue
            target.parent.mkdir(parents=True,exist_ok=True)
            with z.open(i) as source,target.open("xb") as out:
                while True:
                    if stopped():raise ValueError("Update cancelled")
                    chunk=source.read(1024*1024)
                    if not chunk:break
                    out.write(chunk)
            if i.file_size:files.add("/".join(p.parts[1:]))
    folder=dest/app
    if not required(app)<=files or not any(n.startswith("_internal/") for n in files):raise ValueError("Incomplete application update")
    with (folder/(app+".exe")).open("rb") as f:
        if f.read(2)!=b"MZ":raise ValueError("Invalid Windows executable")
    v=identity(folder,app)
    if v["development_revision"]!=record["revision"] or v["commit"]!=record["commit"]:raise ValueError("Update build identity differs")
    return folder
def pointer(app,root=None):
    return Path(root or root_dir())/(app+".json")
def selected(app,root=None):
    root=Path(root or root_dir()).resolve()
    try:
        v=read_json(pointer(app,root),65536)
        name=v["folder"]
        if not re.fullmatch(r"r[0-9]+-[a-f0-9]{12}",name):return None
        f=root/app/name
        if f.is_symlink() or f.resolve().parent!=(root/app).resolve():return None
        meta=identity(f,app);exe=f/(app+".exe")
        if meta["development_revision"]!=v["revision"] or meta["commit"]!=v["commit"] or not exe.is_file() or digest(exe)!=v["executable_sha256"]:return None
        return f,meta
    except (OSError,ValueError,KeyError,TypeError):return None
def atomic_json(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    fd,n=tempfile.mkstemp(prefix=".update-",dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:json.dump(value,f,indent=2)
        os.replace(n,path)
    finally:Path(n).unlink(missing_ok=True)
@contextmanager
def installation_lock(app,root):
    # Kernel-owned lock releases even if an updater process is killed.
    if app not in APPS:raise ValueError("Unknown application")
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    with (root/(app+".lock")).open("a+b") as lock:
        if lock.seek(0,2)==0:lock.write(b"0");lock.flush()
        lock.seek(0)
        try:
            if os.name=="nt":
                import msvcrt
                msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError as exc:raise ValueError("Another instance is already updating this tool") from exc
        try:yield
        finally:
            if os.name=="nt":
                lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_UNLCK,1)
            else:fcntl.flock(lock,fcntl.LOCK_UN)

def install(app,release,record,*,root=None,minimum=0,progress=lambda *_:None,stopped=lambda:False,opener=None):
    root=Path(root or root_dir()).resolve()
    with installation_lock(app,root):
        return _install(app,release,record,root=root,minimum=minimum,progress=progress,stopped=stopped,opener=opener)

def _install(app,release,record,*,root,minimum,progress,stopped,opener):
    if app not in APPS or record["asset"]!=asset_name(app):raise ValueError("Wrong application package")
    root=Path(root or root_dir()).resolve();root.mkdir(parents=True,exist_ok=True)
    prev=selected(app,root)
    if record["revision"]<=max(minimum,prev[1]["development_revision"] if prev else 0):raise ValueError("No newer application update")
    folder=root/app;folder.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".stage-",dir=folder) as temp:
        work=Path(temp);archive=work/"download.zip"
        get_asset(release,record["asset"],archive,sha=record["sha256"],progress=progress,stopped=stopped,opener=opener)
        staged=unpack(archive,work,app,record,stopped)
        if stopped():raise ValueError("Update cancelled")
        name="r"+str(record["revision"])+"-"+record["commit"][:12];final=folder/name
        if final.exists():raise ValueError("Version directory already exists; previous installation retained")
        # Atomic directory move on the same volume. Leave previous app and
        # user data untouched; failed download/extraction never changes pointer.
        staged.rename(final)
        try:
            atomic_json(pointer(app,root),{"folder":name,"revision":record["revision"],"commit":record["commit"],"executable_sha256":digest(final/(app+".exe"))})
        except OSError:
            # Only the newly created inactive directory may be removed.
            shutil.rmtree(final,ignore_errors=True);raise
    return final
def launch(app,folder,args=()):
    exe=Path(folder)/(app+".exe")
    if not exe.is_file():raise ValueError("Updated executable missing")
    env=dict(os.environ)
    # PyInstaller 6: separate application, not a fork of the old bootloader.
    env["PYINSTALLER_RESET_ENVIRONMENT"]="1"
    for k in tuple(env):
        if k.startswith("_PYI_"):env.pop(k,None)
    subprocess.Popen([str(exe),*args],**quiet_process_kwargs(),cwd=str(folder),env=env,close_fds=True)
def remember_portable_tools(folder):
    # Keep previously downloaded external tools discoverable after moving
    # into a managed application directory. Never move or delete user data.
    folder=Path(folder).resolve();tools=folder/"tools"
    if not tools.is_dir() or root_dir().resolve() in folder.parents:return
    path=root_dir()/"legacy-tools.json"
    try:rows=read_json(path,65536)
    except (OSError,ValueError):rows=[]
    if not isinstance(rows,list):rows=[]
    rows=[v for v in rows if isinstance(v,str) and len(v)<1024 and v!=str(tools)]
    atomic_json(path,[str(tools),*rows[:15]])

def legacy_tools():
    try:
        rows=read_json(root_dir()/"legacy-tools.json",65536)
        if isinstance(rows,list):return tuple(Path(v) for v in rows[:16] if isinstance(v,str) and Path(v).is_absolute() and Path(v).is_dir())
    except (OSError,ValueError):pass
    return ()

def redirect(app):
    if not getattr(sys,"frozen",False) or "--no-update-redirect" in sys.argv or any(a.startswith("--") for a in sys.argv[1:]):return False
    current=Path(sys.executable).resolve().parent
    found=selected(app)
    if not found or found[0].resolve()==current or found[1]["development_revision"]<=current_revision(app):return False
    if app=="XBETune-Debug":
        try:remember_portable_tools(current)
        except OSError:pass
    launch(app,found[0],sys.argv[1:]);return True
