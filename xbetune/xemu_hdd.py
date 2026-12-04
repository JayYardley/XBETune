"""Provision only the official public xemu test HDD, never private firmware."""
from pathlib import Path
import hashlib
import json
import os
import re
import struct
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile

VERSION = "1.0"
NAME = "xbox_hdd.qcow2"
ASSET = NAME + ".zip"
SOURCE = "https://github.com/xemu-project/xemu-hdd-image/releases/download/1.0/" + ASSET
METADATA = "https://api.github.com/repos/xemu-project/xemu-hdd-image/releases/tags/1.0"
LIMIT = 64 * 1024 * 1024


def root_dir():
    from .tool_manager import install_root
    return install_root() / "xemu-hdd-1.0"


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def check_disk(path):
    if not path.is_file() or not 72 <= path.stat().st_size <= LIMIT:
        raise ValueError("Unexpected test HDD size")
    with path.open("rb") as stream:
        header = stream.read(72)
    magic, version, backing, backing_size, cluster_bits, virtual_size = struct.unpack(">4sIQIIQ", header[:32])
    if (magic != b"QFI\xfb" or version not in (2, 3) or backing or backing_size
            or not 9 <= cluster_bits <= 21 or virtual_size != 8 * 1024**3):
        raise ValueError("Expected standalone 8 GiB QCOW2 test HDD")


def cached(root=None):
    root = Path(root or root_dir())
    try:
        disk = root / NAME
        meta = json.loads((root / "source.json").read_text(encoding="utf-8"))
        if meta["source"] != SOURCE or meta["version"] != VERSION:
            return ""
        check_disk(disk)
        if sha(disk) != meta["disk_sha256"]:
            return ""
        return str(disk)
    except (OSError, ValueError, KeyError, TypeError):
        return ""


def open_official(url, opener):
    request = urllib.request.Request(url, headers={"User-Agent": "XBETune", "Accept": "application/json" if url == METADATA else "application/octet-stream"})
    response = opener(request, timeout=25)
    target = urllib.parse.urlparse(response.geturl())
    if target.scheme != "https" or not (target.hostname in ("github.com", "api.github.com")
                                         or (target.hostname or "").endswith(".githubusercontent.com")):
        response.close()
        raise ValueError("Unexpected HDD download host")
    return response


def ensure(root=None, progress=lambda *_: None, stopped=lambda: False, opener=None):
    root = Path(root or root_dir())
    existing = cached(root)
    if existing:
        return existing
    opener = opener or urllib.request.urlopen
    root.mkdir(parents=True, exist_ok=True)
    with open_official(METADATA, opener) as response:
        raw = response.read(1024*1024 + 1)
    if len(raw) > 1024*1024:
        raise ValueError("Unexpected HDD release metadata size")
    release = json.loads(raw)
    matches = [a for a in release.get("assets", []) if a.get("name") == ASSET]
    if release.get("tag_name") != VERSION or len(matches) != 1:
        raise ValueError("Pinned HDD release asset missing")
    asset = matches[0]
    size, published = asset.get("size"), asset.get("digest")
    if asset.get("browser_download_url") != SOURCE or type(size) != int or not 0 < size <= LIMIT:
        raise ValueError("Unexpected official HDD asset metadata")
    if published is not None and not re.fullmatch(r"sha256:[a-f0-9]{64}", published):
        raise ValueError("Unsupported official HDD digest")
    with tempfile.TemporaryDirectory(prefix=".hdd-", dir=root) as temp:
        work = Path(temp)
        archive = work / ASSET
        count = 0
        deadline = time.monotonic() + 180
        with open_official(SOURCE, opener) as response, archive.open("wb") as out:
            while True:
                if stopped() or time.monotonic() > deadline:
                    raise ValueError("HDD download cancelled or timed out")
                block = response.read(256*1024)
                if not block:
                    break
                count += len(block)
                if count > size:
                    raise ValueError("HDD archive exceeds published size")
                out.write(block)
                progress(count, size)
        actual = sha(archive)
        if count != size or (published and published != "sha256:" + actual):
            raise ValueError("Official HDD download size or digest mismatch")
        disk = work / NAME
        with zipfile.ZipFile(archive) as z:
            entries = z.infolist()
            candidates = [entry for entry in entries if entry.filename == NAME]
            if len(entries) > 16 or len(candidates) != 1:
                raise ValueError("Unexpected HDD archive layout")
            member = candidates[0]
            if not 72 <= member.file_size <= LIMIT or (member.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("Unsafe HDD archive member")
            # Extract only the exact filename, never other archive paths.
            with z.open(member) as src, disk.open("xb") as out:
                while True:
                    if stopped():
                        raise ValueError("HDD setup cancelled")
                    block = src.read(256*1024)
                    if not block:
                        break
                    out.write(block)
        check_disk(disk)
        meta = work / "source.json"
        meta.write_text(json.dumps({"source": SOURCE, "version": VERSION,
                                    "archive_sha256": actual, "published_digest_verified": bool(published),
                                    "disk_sha256": sha(disk),
                                    "credit": "xemu project / Matt Borgerson and contributors"}, indent=2), encoding="utf-8")
        # Existing valid cache wins if another instance completed meanwhile.
        existing = cached(root)
        if existing:
            return existing
        os.replace(disk, root / NAME)
        os.replace(meta, root / "source.json")
    return str(root / NAME)
