"""Optional, independently read-back-verified complete-game research XISO.

The only input is the already checked, isolated entry-test game folder.
Never pack just the XBE candidates, never modify a live game, never
upload an ISO, and never infer Xbox boot or gameplay compatibility.
"""
from __future__ import annotations

from pathlib import Path
import hashlib
import shutil
import subprocess
import tempfile
import time

from .companion_entry_media import _paths, _hash, RESERVE_BYTES
from .overlay_companion import CompanionError
from .process_utils import quiet_process_kwargs

MAX_ISO_BYTES=16*1024*1024*1024
MAX_SECONDS=3600
TOOL_NAMES=("xdvdfs","xdvdfs.exe","xdvdfs-cli","xdvdfs-cli.exe")


def _digest(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for part in iter(lambda:f.read(1024*1024),b""):
            h.update(part)
    return h.hexdigest()


def _run(argv,*,stopped,runner,progress,label):
    if stopped():
        raise CompanionError("Entry research XISO cancelled")
    progress(label)
    if runner is not None:
        result=runner(argv)
        if stopped():
            raise CompanionError("Entry research XISO cancelled")
        if not result or result.returncode!=0:
            raise ValueError("Pinned xdvdfs stage did not succeed")
        return
    proc=None
    try:
        proc=subprocess.Popen(
            argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,**quiet_process_kwargs())
        started=time.monotonic()
        while proc.poll() is None:
            if stopped():
                proc.terminate()
                raise CompanionError("Entry research XISO cancelled")
            if time.monotonic()-started>MAX_SECONDS:
                proc.terminate()
                raise ValueError("Bounded XISO packaging stage could not finish")
            time.sleep(.1)
        if proc.returncode!=0:
            raise ValueError("Pinned xdvdfs stage did not succeed")
    except OSError as e:
        raise ValueError("Pinned xdvdfs tool could not run") from e
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def pack_verified(directory,packer,*,progress=lambda text:None,
                  stopped=lambda:False,runner=None):
    """Build a separate full-game ISO and unpack/re-hash *every* file.

    If no safe tool/capacity is present, keep the separate complete
    game folder and honestly mark the ISO unavailable. Cancellation
    aborts the enclosing transaction instead of leaving partial output.
    """
    root=Path(directory)
    game=root/"game"
    iso=root/"entry-research.iso"
    if game.is_symlink() or not game.is_dir():
        return {"status":"unavailable","reason":"Complete prepared game media missing",
                "boot_verified":False}
    if packer is None or str(packer)=="":
        return {"status":"unavailable","reason":"No independently selected xdvdfs tool",
                "boot_verified":False}
    tool=Path(packer).expanduser()
    if (tool.is_symlink() or not tool.is_file() or
        tool.name.casefold() not in TOOL_NAMES):
        return {"status":"unavailable","reason":"An approved local xdvdfs tool is required",
                "boot_verified":False}
    if stopped():
        raise CompanionError("Entry research XISO cancelled")
    try:
        originals,dirs=_paths(game)
        if not originals:
            raise ValueError("Complete game contains no files")
        total=sum(p.stat().st_size for p in originals.values())
        # One new ISO and one independent unpack tree, beyond the
        # existing complete copied game. Avoid creating XBE-only ISOs
        # on a machine without enough disk for full readback.
        if total>MAX_ISO_BYTES or shutil.disk_usage(root).free<total*2+RESERVE_BYTES:
            raise ValueError("Insufficient disk for complete-game ISO plus full readback")
        initial={name:_hash(p) for name,p in originals.items()}
        with tempfile.TemporaryDirectory(prefix=".xiso-verify-",dir=root) as td:
            extracted=Path(td)/"unpacked"
            _run([str(tool),"pack",str(game),str(iso)],
                 stopped=stopped,runner=runner,progress=progress,
                 label="Building complete research XISO from all game assets")
            if iso.is_symlink() or not iso.is_file() or not 2048<=iso.stat().st_size<=MAX_ISO_BYTES:
                raise ValueError("Complete research XISO was not created correctly")
            packed_size=iso.stat().st_size
            packed_digest=_digest(iso)
            _run([str(tool),"unpack",str(iso),str(extracted)],
                 stopped=stopped,runner=runner,progress=progress,
                 label="Reading the entire XISO back to verify game assets")
            copied,copied_dirs=_paths(extracted)
            if set(originals)!=set(copied) or dirs!=copied_dirs:
                raise ValueError("Packed XISO did not preserve every file and directory")
            for name,p in originals.items():
                if stopped():raise CompanionError("Entry research XISO cancelled")
                if _hash(p)!=initial[name] or _hash(copied[name])!=initial[name]:
                    raise ValueError("Packed XISO asset or source file differs")
            # The archive read back must be byte-identical to the archive
            # first produced, not merely to a later concurrent overwrite.
            if (iso.is_symlink() or iso.stat().st_size!=packed_size
                or _digest(iso)!=packed_digest):
                raise ValueError("Research XISO changed during independent readback")
        # Reading back the ISO proves its bytes/files, NOT xemu boot.
        return {
            "status":"complete_iso_full_readback_verified",
            "relative_file":"entry-research.iso",
            "sha256":packed_digest,
            "size_bytes":packed_size,
            "file_count":len(originals),
            "readback_assets_verified":True,
            "boot_verified":False,
            "hardware_verified":False,
            "gameplay_verified":False,
        }
    except CompanionError:
        iso.unlink(missing_ok=True)
        raise
    except (OSError,ValueError,TypeError) as e:
        iso.unlink(missing_ok=True)
        return {"status":"unavailable","reason":str(e)[:220],
                "boot_verified":False}


def verify_existing(directory,details,full_media):
    """Safe reusable ISO cache: source game is rechecked separately."""
    root=Path(directory)
    iso=root/"entry-research.iso"
    if not isinstance(details,dict):
        raise CompanionError("Existing ISO qualification report missing")
    if details.get("status")=="unavailable":
        if iso.exists() or iso.is_symlink():
            raise CompanionError("Unqualified ISO unexpectedly exists")
        return
    if (details.get("status")!="complete_iso_full_readback_verified"
        or (full_media or {}).get("status")!="copied_complete_selected_game"
        or details.get("relative_file")!="entry-research.iso"
        or details.get("readback_assets_verified") is not True
        or details.get("boot_verified") is not False
        or details.get("hardware_verified") is not False
        or details.get("gameplay_verified") is not False):
        raise CompanionError("Existing ISO qualification metadata changed")
    try:
        if iso.is_symlink() or not iso.is_file() or not 2048<=iso.stat().st_size<=MAX_ISO_BYTES:
            raise CompanionError("Verified XISO disappeared or became linked")
        if details.get("size_bytes")!=iso.stat().st_size or details.get("sha256")!=_digest(iso):
            raise CompanionError("Verified XISO contents changed")
        originals,_=_paths(root/"game")
        if len(originals)!=details.get("file_count"):
            raise CompanionError("Source media file count changed")
    except (OSError,ValueError,TypeError,KeyError) as e:
        if isinstance(e,CompanionError):
            raise
        raise CompanionError("Could not verify existing XISO") from e
