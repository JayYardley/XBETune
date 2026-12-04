"""Position-independent runtime configuration contract, not an injected hook.

Only an independently verified loaded-image path may be used to locate
the game root. The final binary hash is deliberately excluded from all
baked identities (it would create a self-referential hash).
"""
import hashlib
import re
import struct
from urllib.parse import quote
from .patch_config import ConfigError, section

MAX_INI_BYTES=256*1024
CURRENT_READER_BYTES=16*1024  # legacy injected/fixture reader
STANDARD_STREAM_SCRATCH=4096+512
STANDARD_STREAM_MAX_BYTES=MAX_INI_BYTES
MAX_PATH=1024
MAX_SECTION=2048
MAGIC=b"XBTC"
VERSION=1

def descriptor(path, original_sha256, patch_id, ini_name):
    identity=section(path,original_sha256)
    if not isinstance(patch_id,str) or not patch_id or len(patch_id)>1024:
        raise ConfigError("Invalid runtime patch identity")
    if not isinstance(ini_name,str) or not re.fullmatch(r"xbetune(?:-[1-9][0-9]{0,3})?\.ini",ini_name):
        raise ConfigError("Invalid runtime INI filename")
    if any(ord(c)<32 or c in '<>:"|?*' for c in path):
        raise ConfigError("Invalid runtime executable path")
    relative="..\\"*path.count("/") + ini_name
    key="runtime:"+identity[4:]+":"+quote(patch_id,safe="._-")
    return {"version":VERSION,"path":path,"source_sha256":original_sha256,
            "patch_id":patch_id,"ini_name":ini_name,"relative_ini":relative,"section":key}

def encode(d):
    """Future hook embeds this blob in data storage, not the final XBE hash."""
    if d!=descriptor(d["path"],d["source_sha256"],d["patch_id"],d["ini_name"]):
        raise ConfigError("Invalid runtime descriptor")
    try: path_bytes=d["path"].replace("/","\\").encode("ascii")
    except UnicodeEncodeError as exc:raise ConfigError("Runtime reader requires ASCII Xbox executable paths") from exc
    parts=[path_bytes,d["relative_ini"].encode("ascii"),d["section"].encode("ascii")]
    if len(parts[0])>MAX_PATH or len(parts[1])>MAX_PATH or len(parts[2])>MAX_SECTION:
        raise ConfigError("Runtime descriptor exceeds supported buffer")
    return struct.pack("<4sHHHH",MAGIC,VERSION,*map(len,parts))+b"".join(x+b"\0" for x in parts)

def resolve_ini(d, loaded_path):
    """Host reference for root calculation. No fallback to CWD or D:.
    
    Reject relocated individual binaries, unknown/relative paths, device
    mismatches and directory traversal. A complete game can be moved intact.
    """
    encode(d)
    if not isinstance(loaded_path,str) or len(loaded_path)>2048 or any(ord(c)<32 or ord(c)>126 or c in '<>"|?*/' for c in loaded_path):
        raise ConfigError("Actual loaded executable path required")
    if re.match(r"(?i)^[a-z]:\\",loaded_path):
        prefix, tail=loaded_path[:3],loaded_path[3:]
    else:
        match=re.match(r"(?i)^\\Device\\(?:CdRom0|Harddisk0\\Partition[0-9]+)\\",loaded_path)
        if not match:
            raise ConfigError("Unrecognized loaded executable device")
        prefix,tail=loaded_path[:match.end()],loaded_path[match.end():]
    parts=tail.split("\\")
    wanted=d["path"].split("/")
    if any(p in ("",".","..") or ":" in p for p in parts) or len(parts)<len(wanted) or [p.casefold() for p in parts[-len(wanted):]]!=[p.casefold() for p in wanted]:
        raise ConfigError("Loaded executable location differs from patch identity")
    root=parts[:-len(wanted)]
    return prefix+"\\".join(root+[d["ini_name"]])

def blob_sha256(d):
    return hashlib.sha256(encode(d)).hexdigest()
