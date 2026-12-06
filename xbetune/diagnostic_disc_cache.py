"""Private, process-local disc reuse for diagnostic suites.
XDVDFS format: https://xboxdevwiki.net/XDVDFS
Never modify user media. Replace the root XBE in our own packed image,
with independent packer copy-out before and after. Variable-length XBEs
use a bounded private appended extent and an exact root entry update.
"""
from contextlib import contextmanager
from pathlib import Path
from threading import RLock
import hashlib,os,struct,subprocess,tempfile

SECTOR=2048
MAGIC=b"MICROSOFT*XBOX*MEDIA"
LOCK=RLock()
ACTIVE=None

def digest(path):
    with Path(path).open("rb") as f:
        h=hashlib.sha256()
        for block in iter(lambda:f.read(1024*1024),b""):h.update(block)
        return h.hexdigest()

def fingerprint(source):
    root=Path(source)
    if root.is_symlink():raise ValueError("Linked game source")
    root=root.resolve(strict=True)
    h=hashlib.sha256()
    def add(p):
        if p.is_symlink():raise ValueError("Linked game asset")
        st=p.stat()
        if not p.is_file() and not p.is_dir():raise ValueError("Special game asset")
        h.update(repr((str(p.relative_to(root)),st.st_size,st.st_mtime_ns,st.st_ctime_ns,st.st_ino)).encode())
    add(root)
    if root.is_dir():
        for base,dirs,files in os.walk(root,followlinks=False):
            dirs.sort();files.sort()
            for name in dirs+files:add(Path(base)/name)
        matches=[p for p in root.iterdir() if p.name.casefold()=="default.xbe"]
        if len(matches)!=1 or not matches[0].is_file():raise ValueError("Missing original XBE")
        h.update(digest(matches[0]).encode())
    elif root.suffix.lower()==".cci":
        raise ValueError("Multipart CCI requires normal preparation")
    return h.hexdigest()

class Suite:
    def __init__(self,folder,key):
        self.key=key
        self.temp=tempfile.TemporaryDirectory(prefix="xbt-suite-media-",dir=folder)
        self.work=Path(self.temp.name)
        self.invalidate()
    def invalidate(self):
        self.identity=None
        self.stat=None
        self.candidate=None
        self.base_size=None
        for p in (self.work/"test.iso",self.work/"test.iso.xbetune-xiso.json",self.work/"manifest.json"):
            p.unlink(missing_ok=True)
    def close(self):self.temp.cleanup()

@contextmanager
def scope(folder,session):
    global ACTIVE
    if not folder or not session.get("id"):
        yield None;return
    key=(str(Path(folder).resolve()),session["id"])
    with LOCK:
        if ACTIVE is not None and ACTIVE.key!=key:
            ACTIVE.close();ACTIVE=None
        if ACTIVE is None:ACTIVE=Suite(folder,key)
        yield ACTIVE

def release(folder,session):
    global ACTIVE
    if not folder or not session.get("id"):return
    with LOCK:
        if ACTIVE is not None and ACTIVE.key==(str(Path(folder).resolve()),session["id"]):
            ACTIVE.close();ACTIVE=None

def extent_details(image):
    size=image.stat().st_size
    with image.open("rb") as f:
        f.seek(32*SECTOR);header=f.read(SECTOR)
        if len(header)!=SECTOR or header[:20]!=MAGIC or header[-20:]!=MAGIC:raise ValueError("Not a standalone packed XISO")
        sector,n=struct.unpack_from("<II",header,20)
        start=sector*SECTOR
        if not 14<=n<=1024*1024 or start<33*SECTOR or start+n>size:raise ValueError("Invalid XISO root")
        f.seek(start);data=f.read(n)
        pending=[0];seen=set();entries=[]
        while pending:
            off=pending.pop()
            if off in seen or off+14>len(data) or len(seen)>=65536:raise ValueError("Invalid directory tree")
            seen.add(off)
            left,right,sec,length,attr,nm=struct.unpack_from("<HHIIBB",data,off)
            if not nm or off+14+nm>len(data):raise ValueError("Invalid directory entry")
            name=data[off+14:off+14+nm].decode("ascii")
            lo=sec*SECTOR
            if length and (lo<33*SECTOR or lo+length>size):raise ValueError("Invalid asset extent")
            entries.append((name.casefold(),lo,length,attr,start+off))
            pending.extend(v*4 for v in (left,right) if v not in (0,0xffff))
        matches=[(lo,n,entry) for name,lo,n,attr,entry in entries if name=="default.xbe" and not attr&0x10]
        if len(matches)!=1:raise ValueError("No unique root default.xbe")
        lo,n,entry=matches[0]
        if n<=0 or lo<start+len(data) and start<lo+n:raise ValueError("XBE overlaps directory")
        if any(name!="default.xbe" and length and lo<pos+length and pos<lo+n for name,pos,length,attr,_ in entries):raise ValueError("Overlapping root assets")
        if sum(name=="default.xbe" for name,*_ in entries)!=1:raise ValueError("Duplicate root XBE")
        return lo,n,entry

def extent(image):return extent_details(image)[:2]

def readback(disc,packer,expected):
    from .process_utils import quiet_process_kwargs
    with tempfile.TemporaryDirectory(prefix="readback-",dir=disc.parent) as td:
        out=Path(td)/"default.xbe"
        run=subprocess.run([str(Path(packer).resolve()),"copy-out",str(disc),"default.xbe",str(out)],**quiet_process_kwargs(),capture_output=True,timeout=90)
        if run.returncode or not out.is_file() or digest(out)!=expected:raise ValueError("Independent disc XBE readback failed")

def swap(disc,packer,candidate,old_sha,new_sha,stopped,*,base_size=None):
    lo,n,entry=extent_details(disc)
    if disc.is_symlink() or candidate.is_symlink() or not candidate.is_file():raise ValueError("Invalid private disc or candidate")
    length=candidate.stat().st_size
    if not 0<length<=256*1024*1024 or digest(candidate)!=new_sha:raise ValueError("Candidate size or hash differs")
    current=disc.stat().st_size
    aligned=lambda v:(v+SECTOR-1)//SECTOR*SECTOR
    if length!=n:
        # Only an original-size identity retained from our pack operation
        # permits relocation. The original game assets remain byte-for-byte.
        if type(base_size)!=int or not 33*SECTOR<=base_size<=current or base_size%SECTOR:raise ValueError("No verified original disc extent")
        if current!=base_size and not (lo==base_size and current==aligned(lo+n)):
            raise ValueError("Unexpected cached disc tail")
        if entry+12>base_size or base_size+aligned(length)>8*1024**3:raise ValueError("Unsupported relocated XISO size")
        new_lo=base_size
    else:new_lo=lo
    readback(disc,packer,old_sha)
    if stopped():raise ValueError("Cancelled")
    data=candidate.read_bytes()
    if len(data)!=length or hashlib.sha256(data).hexdigest()!=new_sha:raise ValueError("Candidate changed")
    with disc.open("r+b") as f:
        f.seek(lo);old=f.read(n)
        if hashlib.sha256(old).hexdigest()!=old_sha:raise ValueError("Cached extent differs")
        if length!=n:
            f.seek(entry+4)
            if f.read(8)!=struct.pack("<II",lo//SECTOR,n):raise ValueError("Root directory entry changed")
            # Reuse the exact same tail position for later variants; never
            # append a second copy of the game assets.
            f.seek(new_lo);f.write(data)
            f.write(bytes(aligned(length)-length))
            f.truncate(new_lo+aligned(length))
            f.seek(entry+4);f.write(struct.pack("<II",new_lo//SECTOR,length))
        else:
            f.seek(lo);f.write(data)
        f.flush();os.fsync(f.fileno())
    if extent(disc)!=(new_lo,length):raise ValueError("Relocated XBE extent differs")
    readback(disc,packer,new_sha)
    if stopped():raise ValueError("Cancelled")
