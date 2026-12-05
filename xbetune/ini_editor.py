"""Provisional lossless XBETune INI editing model, independent of Qt.

Only known mutable fields in existing exact identities are changed.
Unknown sections, comments, metadata and newline style survive byte-for-byte.
No XBE writes, schema migration or session-manifest resealing.
"""
from pathlib import Path
import hashlib,os,re,tempfile
from urllib.parse import unquote
from . import hardware_config as H,overlay_metrics as M
from .patch_config import ConfigError,section

from .runtime_config import MAX_INI_BYTES as MAX_BYTES,CURRENT_READER_BYTES
NAME=re.compile(r"xbetune(?:-[1-9][0-9]{0,3})?\.ini")
RUNTIME=re.compile(r"runtime:([^:]+):([0-9a-f]{64}):([^:]+)")
HEADER=re.compile(r"[ \t]*\[([^\[\]]+)\][ \t]*")
KEY=re.compile(r"([ \t]*)([^= \t][^=]*?)([ \t]*=[ \t]*)(.*?)([ \t]*)")
def read_file(path):
    p=Path(path)
    if p.is_symlink() or not p.is_file():raise ConfigError("Choose an existing regular INI file.")
    with p.open("rb") as f:raw=f.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:raise ConfigError("INI exceeds the supported runtime size.")
    return raw

class Document:
    def __init__(self,raw):
        if not isinstance(raw,bytes) or len(raw)>MAX_BYTES or any(c not in (9,10,13) and not 32<=c<=126 for c in raw):
            raise ConfigError("Unsupported INI encoding or size; expected bounded ASCII.")
        if re.search(rb"\r(?!\n)",raw):raise ConfigError("Use LF or CRLF line endings.")
        self.raw=raw;self.lines=raw.decode("ascii").splitlines(keepends=True)
        self.sections={};current=None
        for i,line in enumerate(self.lines):
            s=line.rstrip("\r\n")
            if len(line.rstrip("\n"))>4096:raise ConfigError("INI line exceeds runtime limit.")
            if "\r" in s:raise ConfigError("Unsupported line endings.")
            if not s.strip() or s.lstrip().startswith(("#",";")):continue
            if s.lstrip().startswith("["):
                m=HEADER.fullmatch(s)
                if not m or len(m[1])>2048:raise ConfigError("Malformed or oversized section header.")
                current=m[1]
                if current in self.sections:raise ConfigError("Duplicate section; refusing ambiguous edits.")
                self.sections[current]={};continue
            m=KEY.fullmatch(s)
            if current is None or not m:raise ConfigError("Malformed INI entry.")
            key=m[2].strip()
            if key in self.sections[current]:raise ConfigError("Duplicate key; refusing ambiguous edits.")
            self.sections[current][key]=(i,m[4])
        self.members={}
        for name in self.sections:
            m=RUNTIME.fullmatch(name)
            if not m:continue
            try:
                path=unquote(m[1],errors="strict")
                if section(path,m[2])!="xbe:"+m[1]+":"+m[2]:continue
                if any(ord(c)<32 or ord(c)>126 or c in '<>"|?*' for c in path):continue
            except (UnicodeError,ValueError):continue
            values=self.values(name)
            # A future declared schema is read-only to this editor. Legacy
            # standalone diagnostic exports have no [xbetune] header.
            if "xbetune" in self.sections:
                header=self.values("xbetune")
                if header.get("schema")!="xbetune-patch-ini-v1" or header.get("runtime_contract") not in (None,"1","2"):continue
            if m[3]==H.PATCH_ID:
                # Recognize known four-key schema; allow repair of invalid
                # values but never insert missing keys or new identities.
                if all(k in values for k in H.FIELDS):
                    consumer=values.get("runtime_consumer","unknown")
                    controls=()
                    if consumer in ("standard_debug_overlay_v3","standard_debug_metrics_v4","standard_debug_mode_v5") and "overlay_enabled" in values:
                        controls=("overlay_enabled",)
                        if consumer=="standard_debug_metrics_v4" and all(k in values for k in M.KEYS):controls+=M.KEYS
                        elif consumer=="standard_debug_metrics_v4":controls=()
                    self.members[name]={"path":path,"checksum":m[2],"kind":"hardware",
                        "consumer":consumer,"overlay_controls":controls}
            elif m[3]=="diagnostic-config" and "enabled" in values and "relative_ini_json" not in values:
                self.members[name]={"path":path,"checksum":m[2],"kind":"diagnostic","consumer":"experimental"}
        if not self.members:raise ConfigError("No supported editable XBETune sections found. This version preserves but cannot edit other patch settings.")
        self.pending={}
    def values(self,name):
        return {k:v for k,(_,v) in self.sections[name].items()}
    def hardware(self,name):
        if self.members[name]["kind"]!="hardware":raise ConfigError("Not a hardware profile.")
        if name in self.pending and all(k in self.pending[name] for k in H.FIELDS):return {k:self.pending[name][k] for k in H.FIELDS}
        vals=self.values(name)
        try:
            if any(not re.fullmatch(r"[0-9]{1,10}",vals[k]) for k in H.FIELDS):raise ValueError()
            return H.effective({k:int(vals[k]) for k in H.FIELDS})
        except (ValueError,KeyError):return H.stock()
    def hardware_status(self,name):
        from .hardware_config import resolve
        return resolve(self.raw,name)["source"]
    def set_hardware(self,name,values):
        if self.members[name]["kind"]!="hardware":raise ConfigError("Not a hardware profile.")
        self.pending.setdefault(name,{}).update(H.validate(values))
    def overlay_values(self,name):
        keys=self.members[name].get("overlay_controls",())
        if not keys:raise ConfigError("No supported overlay controls in this runtime section.")
        raw={**self.values(name),**self.pending.get(name,{})}
        if self.members[name]["consumer"]=="standard_debug_mode_v5":return {"overlay_enabled":int(raw["overlay_enabled"]) if str(raw["overlay_enabled"]) in ("0","1","2") else 0}
        return {k:int(str(raw[k])=="1") for k in keys}
    def set_overlay(self,name,values):
        keys=self.members[name].get("overlay_controls",())
        allowed=(0,1,2) if self.members[name]["consumer"]=="standard_debug_mode_v5" else (0,1)
        if not keys or set(values)!=set(keys) or any(type(v)!=int or v not in allowed for v in values.values()):raise ConfigError("Invalid overlay display settings.")
        self.pending.setdefault(name,{}).update(values)
    def reader_limit(self):
        # A shared INI must obey the smallest installed reader limit.
        legacy=any(m["kind"]=="diagnostic" or m["consumer"] not in ("not_installed","unknown","standard_debug_stream_v2","standard_debug_overlay_v3","standard_debug_metrics_v4","standard_debug_mode_v5") for m in self.members.values())
        return CURRENT_READER_BYTES if legacy else MAX_BYTES
    def set_diagnostic(self,name,enabled):
        if self.members[name]["kind"]!="diagnostic" or type(enabled)!=int or enabled not in (0,1):raise ConfigError("Invalid diagnostic setting.")
        self.pending[name]={"enabled":enabled}
    def render(self):
        lines=list(self.lines)
        for name,values in self.pending.items():
            for key,value in values.items():
                i,old=self.sections[name][key]
                if old==str(value):continue
                line=lines[i];s=line.rstrip("\r\n");m=KEY.fullmatch(s)
                lines[i]=m[1]+m[2]+m[3]+str(value)+m[5]+line[len(s):]
        data="".join(lines).encode("ascii")
        if len(data)>MAX_BYTES:raise ConfigError("Edited INI exceeds runtime size.")
        if self.pending and len(data)>self.reader_limit():
            raise ConfigError("Edited INI exceeds the current "+str(self.reader_limit()//1024)+" KiB runtime file-reader capacity.")
        return data

def binding_status(root,name,member,ini_name):
    """Bounded read-only descriptor search. Not proof of a live hook.
    Preserve editable detached INIs; report missing/mismatched binaries.
    """
    from .runtime_config import descriptor,encode
    try:
        path=Path(root)
        for part in member["path"].split("/"):
            # Case-insensitive exact components (Xbox paths); no basename fallback.
            if not path.is_dir():return "XBE not available"
            matches=[p for p in path.iterdir() if p.name.casefold()==part.casefold()]
            if len(matches)!=1 or matches[0].is_symlink():return "XBE not available or ambiguous"
            path=matches[0]
        if not path.is_file() or path.stat().st_size>64*1024*1024:return "XBE not available for bounded check"
        expected=encode(descriptor(member["path"],member["checksum"],H.PATCH_ID if member["kind"]=="hardware" else "diagnostic-config",ini_name))
        # Descriptor contains original-case path; matching bytes may differ
        # from the normalized section path only in that field. Reconstruct
        # spelling from actual directory components when possible.
        rel=path.relative_to(root).as_posix()
        other=encode(descriptor(rel,member["checksum"],H.PATCH_ID if member["kind"]=="hardware" else "diagnostic-config",ini_name))
        raw=path.read_bytes()
        if raw[:4]!=b"XBEH":return "Not an XBE"
        if expected in raw or other in raw:return "Matching embedded descriptor found (execution unverified)"
        return "No matching embedded descriptor found"
    except (OSError,ValueError):return "XBE check unavailable"

def load(path):
    p=Path(path)
    if not NAME.fullmatch(p.name):raise ConfigError("Open xbetune.ini or its numbered variant; the filename is baked into the XBE.")
    return Document(read_file(p))

def save(path,doc,*,destination=None):
    """In-place save with exclusive backup and atomic replacement, or new copy.

    Do not change the baked filename. Never modify accompanying manifests.
    A simultaneous external writer cannot be fully excluded; recheck just
    before replace and refuse known conflicts.
    """
    source=Path(path)
    target=Path(destination) if destination is not None else source
    if target.name!=source.name or not NAME.fullmatch(target.name):raise ConfigError("Keep the original INI filename.")
    if read_file(source)!=doc.raw:raise ConfigError("INI changed on disk; reopen it before saving.")
    data=doc.render()
    if target.resolve()!=source.resolve():
        if target.exists() or target.is_symlink():raise ConfigError("Destination already exists; choose an empty folder.")
        made=False
        try:
            with target.open("xb") as f:
                made=True;f.write(data);f.flush();os.fsync(f.fileno())
        except BaseException:
            if made:target.unlink(missing_ok=True)
            raise
        return None
    if target.is_symlink():raise ConfigError("Linked INI is not supported.")
    if data==doc.raw:return None
    backup=None
    for i in range(10000):
        candidate=target.with_name(target.name+(".bak" if i==0 else f".bak.{i}"))
        try:
            with candidate.open("xb") as f:f.write(doc.raw);f.flush();os.fsync(f.fileno())
            backup=candidate;break
        except FileExistsError:continue
    if backup is None:raise ConfigError("No unused backup filename.")
    temp=None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent,prefix=".xbetune-",delete=False) as f:
            temp=Path(f.name);f.write(data);f.flush();os.fsync(f.fileno())
        if read_file(target)!=doc.raw:raise ConfigError("INI changed on disk; backup retained, edit refused.")
        os.chmod(temp,target.stat().st_mode)
        os.replace(temp,target)
    finally:
        if temp is not None:temp.unlink(missing_ok=True)
    return backup
