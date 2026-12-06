"""Managed upstream OXOS download; no redistribution or private firmware upload.

Keep the pinned release archive (including upstream notices) but extract ONLY
the one emulator BIOS. Never install the bundled trainers, patches or apps.
The emulator is isolated from network and uses a disposable HDD snapshot.
"""
from dataclasses import dataclass
from pathlib import Path
import hashlib,shutil,tempfile,threading,time,zipfile,stat

VERSION="0.6.6"
NAME="oxos_v0.6.6.zip"
SIZE=7040650
SHA256="770fee371308d79eb7574dad270e25a2b827a28b136e8963abff94805faebe40"
URL="https://github.com/kooscode/oxos/releases/download/v0.6.6/"+NAME
API="https://api.github.com/repos/kooscode/oxos/releases/assets/835495368"
MEMBER="OXOS/bios/bios_v0.6.6.bin"
BIOS="bios_v0.6.6.bin"
LOCK=threading.Lock()

def sha(data):return hashlib.sha256(data).hexdigest()

def verified_archive(path):
    return path.is_file() and not path.is_symlink() and path.stat().st_size==SIZE and sha(path.read_bytes())==SHA256

def bios_bytes(archive):
    if not verified_archive(archive):raise ValueError("OXOS archive does not match pinned upstream SHA-256")
    with zipfile.ZipFile(archive) as z:
        matches=[v for v in z.infolist() if v.filename==MEMBER]
        if len(matches)!=1:raise ValueError("Expected exactly one upstream OXOS emulator BIOS")
        member=matches[0]
        if member.file_size!=1024*1024 or stat.S_ISLNK(member.external_attr>>16):raise ValueError("Unexpected OXOS emulator BIOS layout")
        return z.read(member)

def verify_bios(path):
    path=Path(path)
    if path.name!=BIOS or not path.is_file() or path.is_symlink() or path.stat().st_size!=1024*1024:raise ValueError("Managed OXOS BIOS is absent or invalid")
    if path.read_bytes()!=bios_bytes(path.parent/NAME):raise ValueError("Managed OXOS BIOS differs from its verified archive")
    return str(path.resolve())

def cached(root=None):
    from .tool_manager import roots
    dirs=[Path(root)] if root is not None else [p/("oxos-"+VERSION) for p in roots()]
    for d in dirs:
        try:return verify_bios(d/BIOS)
        except (OSError,ValueError,zipfile.BadZipFile):pass
    return ""

def ensure(root=None,*,progress=lambda _:None,stopped=lambda:False,opener=None):
    from .tool_manager import install_root
    from .release_download import download
    if not LOCK.acquire(blocking=False):raise ValueError("Managed firmware setup already running")
    try:
        if stopped():raise ValueError("Cancelled")
        existing=cached(root)
        if existing:return existing
        root=Path(root) if root is not None else install_root()/("oxos-"+VERSION)
        root.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".oxos-",dir=root) as td:
            temp=Path(td);archive=temp/NAME
            if verified_archive(root/NAME):shutil.copyfile(root/NAME,archive)
            else:
                progress("Downloading official OXOS "+VERSION+" firmware…")
                download([URL,API+("?download="+str(time.time_ns()) if opener is None else "")],archive,limit=SIZE,verify=verified_archive,progress=lambda n,total:progress("Downloading OXOS: "+str(n*100//max(1,total))+"%"),stopped=stopped,opener=opener,deadline=time.monotonic()+120,attempt_seconds=60,idle_seconds=15,prefer_system=True)
            data=bios_bytes(archive)
            if stopped():raise ValueError("Cancelled")
            out=temp/BIOS;out.write_bytes(data)
            # Keep the original archive to preserve its exact provenance and notices.
            # No archive path is used as a filesystem destination.
            archive.replace(root/NAME);out.replace(root/BIOS)
        return verify_bios(root/BIOS)
    finally:LOCK.release()

def managed_firmware(*,progress=lambda _:None,stopped=lambda:False):
    from .xemu_firmware import Firmware
    from . import xemu_hdd
    bios=ensure(progress=progress,stopped=stopped)
    disk=xemu_hdd.ensure(progress=lambda n,total:progress("Preparing test HDD: "+str(n*100//max(1,total))+"%"),stopped=stopped)
    return Firmware("",bios,disk,"","oxos").validated()

def cached_firmware():
    from .xemu_firmware import Firmware
    from . import xemu_hdd
    bios=cached();disk=xemu_hdd.cached()
    if bios and disk:return Firmware("",bios,disk,"","oxos")
    return None

@dataclass(frozen=True)
class Request:
    custom:object=None

def run_preferred(folder,session,exe,request,packer,converter,*,progress=lambda _:None,stopped=lambda:False,finish=lambda:False):
    """One managed attempt; one explicitly configured custom fallback.

    Never combine measurements across kernels. The original diagnostic/media
    identity is validated by native_xemu.run on each attempt.
    """
    # One private disc survives both firmware attempts; process/config/logs do not.
    from .diagnostic_disc_cache import scope
    with scope(folder,session), tempfile.TemporaryDirectory(prefix="xbt-native-media-",dir=folder) as temp:
        return _run_preferred(folder,session,exe,request,packer,converter,progress,stopped,{"work":Path(temp)},finish)

def _run_preferred(folder,session,exe,request,packer,converter,progress,stopped,media_cache,finish):
    from .native_xemu import run
    attempts=[]
    def attempt(kind,fn):
        if stopped():return {"status":"cancelled","firmware_profile":{"kind":kind,"retail_kernel_equivalent":False}}
        try:result=fn()
        except Exception as exc:result={"status":"cancelled" if stopped() else "unavailable","reason":str(exc)[:320]}
        result.setdefault("firmware_profile",{"kind":"oxos","version":VERSION,"release_sha256":SHA256,"retail_kernel_equivalent":False} if kind=="oxos-"+VERSION else {"kind":"custom","retail_kernel_equivalent":False})
        attempts.append({k:result[k] for k in ("status","reason","failure_stage","emulator_launched","firmware_profile","useful","candidate_kind","candidate_sha256","identity_reads","verified_reads","guest_status","sample_errors","run_seconds","emulator_exit_code","visual_evidence","media_reused","media_candidate_sha256","navigation","runtime_fault_observed") if k in result})
        return result
    def managed():
        firmware=managed_firmware(progress=progress,stopped=stopped)
        return run(folder,session,exe,firmware,packer,converter,progress=progress,stopped=stopped,media_cache=media_cache,finish=finish)
    result=attempt("oxos-"+VERSION,managed)
    if result.get("status") in ("unavailable","inconclusive") and not stopped() and not finish() and not result.get("user_finished") and request.custom is not None:
        try:custom=request.custom.validated()
        except (OSError,ValueError):custom=None
        if custom is not None and custom.kind=="custom":
            progress("Managed OXOS test inconclusive; retrying with your configured compatibility firmware…")
            result=attempt("custom",lambda:run(folder,session,exe,custom,packer,converter,progress=progress,stopped=stopped,media_cache=media_cache,finish=finish))
    return {**result,"firmware_attempts":attempts,"physical_hardware_verified":False}
