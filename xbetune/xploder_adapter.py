"""Optional headless external XboxImageXploder integration.

XboxImageXploder by Grimdoomer: https://github.com/grimdoomer/XboxImageXploder
Uses only the documented command-line interface. The Windows package builds the unmodified upstream revision, with credit.
A trusted explicit override is also supported. Never runs against input.
This experimental storage-only backend verifies the resulting XBE, not stdout
or process exit status alone. A loader test is still required.
"""
import hashlib,json,os,struct,subprocess,tempfile,sys
from pathlib import Path
from .process_utils import quiet_process_kwargs
from .xbe import Xbe
from .patch import PatchError
from .runtime_graphics import section_digest

MAX_BYTES=1024*1024
MAX_HEADER=65536
PAGE=4096
WORKSPACE_SECTION_BYTES=32768
WORKSPACE_BYTES=65536
KIND="external-section-control"
def sha(data):return hashlib.sha256(data).hexdigest()
def align(n):return (n+PAGE-1)&~(PAGE-1)
def u32(raw,o):return struct.unpack_from("<I",raw,o)[0]
def validate(x):
    if x.base!=0x10000 or x.build_type not in ("retail","debug") or not 0x178<=x.size_of_headers<=min(MAX_HEADER,len(x.data)) or not 1<=x.num_sections<=1024:raise PatchError("Unsupported XBE header")
    if not x.base<=x.sections_addr or x.sections_addr-x.base+56*x.num_sections>x.size_of_headers:raise PatchError("Invalid section table")
    vr=[];rr=[]
    for s in x.sections:
        if not s.vsize or s.raw_size>s.vsize or s.vaddr<x.base+x.size_of_headers or s.vaddr+s.vsize>0x80000000:raise PatchError("Invalid virtual extent")
        vr.append((s.vaddr,s.vaddr+s.vsize))
        if s.raw_size:
            if s.raw_addr<x.size_of_headers or s.raw_addr+s.raw_size>len(x.data):raise PatchError("Invalid raw extent")
            rr.append((s.raw_addr,s.raw_addr+s.raw_size))
    for ranges in (vr,rr):
        ranges.sort()
        if any(a[1]>b[0] for a,b in zip(ranges,ranges[1:])):raise PatchError("Overlapping XBE sections")
    if not rr:raise PatchError("No raw sections")
    return min(a for a,b in rr)

def header_region(x,field,n):
    if n==0:return b""
    off=u32(x.data,field)-x.base
    if not 0<=off<=x.size_of_headers-n:raise PatchError("Header metadata outside mapped headers")
    return bytes(x.data[off:off+n])

def debug_string(x,field,wide=False):
    ptr=u32(x.data,field)
    if not ptr:return None
    off=ptr-x.base;step=2 if wide else 1
    if not 0<=off<=x.size_of_headers-step:raise PatchError("Debug name outside headers")
    for end in range(off,x.size_of_headers-step+1,step):
        if x.data[end:end+step]==bytes(step):return bytes(x.data[off:end])
    raise PatchError("Unterminated debug name")

def preflight(x,name=".xbtcod"):
    """Check the pinned allocator's one-section header and append requirements."""
    first=validate(x);h=u32(x.data,0x110)
    if h not in (0x178,0x180,0x184):raise PatchError("Unsupported fixed header extent")
    cert=x.cert_addr-x.base
    if not 0<=cert<=x.size_of_headers-4:raise PatchError("Invalid certificate pointer")
    n=u32(x.data,cert)
    if not 0x1d0<=n<=0x1ec or cert+n>x.size_of_headers:raise PatchError("Unsupported certificate extent")
    if x.num_libs>64 or u32(x.data,0x15c):raise PatchError("Unsupported library count or non-kernel imports")
    header_region(x,0x164,16*x.num_libs)
    if h>=0x180:
        count=u32(x.data,0x17c)
        if count>64:raise PatchError("Unsupported library feature count")
        header_region(x,0x178,count*16)
    for field in (0x168,0x16c):
        if u32(x.data,field):header_region(x,field,16)
    for field in (0x14c,0x150,0x154):debug_string(x,field,field==0x154)
    logo_size=u32(x.data,0x174);logo_off=u32(x.data,0x170)-x.base
    if not 0<=logo_off<=x.size_of_headers-logo_size:raise PatchError("Invalid logo extent")
    limit=x.sections[0].vaddr-x.base
    if limit!=first or limit>MAX_HEADER:raise PatchError("Allocator header extent differs from first raw section")
    for sec in x.sections:
        off=u32(x.data,sec.header_off+20)-x.base
        if not 0<=off<x.size_of_headers or x.data.find(b"\0",off,min(x.size_of_headers,off+64))<0:raise PatchError("Invalid section name extent")
    remaining=limit-logo_off-logo_size
    required=(56+len(name)+16+3)&~3
    if remaining<required:raise PatchError(f"XboxImageXploder header capacity: {remaining} bytes available, {required} required for another section")
    pe=u32(x.data,0x13c)
    if pe:
        off=pe-x.base
        if not 0<=off<=len(x.data)-2:raise PatchError("PE pointer outside file")
        if x.data[off:off+2]==b"MZ" and (off>limit or off<logo_off+logo_size or off-logo_off-logo_size<required):
            raise PatchError("Expansion would discard or overlap embedded PE headers")
    return {"header_margin_bytes":remaining,"required_header_bytes":required}

def compare(before,after,name,length):
    """Require one correctly sized appended section and unchanged old body.
    Reject unknown metadata changes rather than silently adopting them."""
    first=validate(before)
    if validate(after)!=first or after.num_sections!=before.num_sections+1:raise PatchError("Unexpected section count or raw layout")
    if after.size_of_headers>first or len(after.data)!=len(before.data)+length or after.data[first:len(before.data)]!=before.data[first:]:raise PatchError("Original image body changed or append extent differs")
    if (before.base,before.entry_point,before.build_type,before.thunk_addr,before.kernel_imports,before.cert,before.libs)!=(after.base,after.entry_point,after.build_type,after.thunk_addr,after.kernel_imports,after.cert,after.libs):raise PatchError("Executable identity changed")
    # Full certificate bytes including keys, not just parsed fields.
    def cert(x):
        off=x.cert_addr-x.base
        if not 0<=off<=x.size_of_headers-4:raise PatchError("Invalid certificate pointer")
        n=u32(x.data,off)
        if not 0x1d0<=n<=x.size_of_headers-off:raise PatchError("Invalid certificate size")
        return x.data[off:off+n]
    if cert(before)!=cert(after):raise PatchError("Certificate bytes changed")
    # Known relocation fields may differ; all other fixed header fields
    # (including TLS, flags, entry point, PE fields) must remain unchanged.
    h=u32(before.data,0x110)
    if not 0x178<=h<=0x184 or u32(after.data,0x110)!=h:raise PatchError("Unsupported fixed header extent")
    relocation={0x108,0x10c,0x118,0x11c,0x120,0x14c,0x150,0x154,0x164,0x168,0x16c,0x170}
    if h>=0x180:relocation.add(0x178)
    if h>=0x184:
        # The upstream allocator clears CodeViewDebugInfoAddress. Restore
        # it only when it points into unchanged, file-backed original data.
        cv=u32(before.data,0x180);out_cv=u32(after.data,0x180)
        if out_cv not in (0,cv):raise PatchError("Unexpected CodeView pointer change")
        if cv and (before.section_of_va(cv) is None or before.read_va(cv,1) is None or after.read_va(cv,1)!=before.read_va(cv,1)):raise PatchError("Cannot preserve CodeView debug pointer")
        relocation.add(0x180)
    for off in range(0x104,h,4):
        if off not in relocation and u32(before.data,off)!=u32(after.data,off):raise PatchError("Unexpected fixed header change at "+hex(off))
    if u32(before.data,0x15c):raise PatchError("Non-kernel import metadata not yet verified")
    if h>=0x180:
        n=u32(before.data,0x17c)
        if n>64 or header_region(before,0x178,n*16)!=header_region(after,0x178,n*16):raise PatchError("Library feature metadata changed")
    for field in (0x14c,0x150,0x154):
        if debug_string(before,field,field==0x154)!=debug_string(after,field,field==0x154):raise PatchError("Debug filename metadata changed")
    pe=u32(before.data,0x13c)-before.base
    if 0<=pe<first and before.data[pe:pe+2]==b"MZ" and before.data[pe:first]!=after.data[pe:first]:raise PatchError("Embedded PE header bytes changed")
    def region(x,field,n):
        ptr=u32(x.data,field)
        if n==0:return b""
        off=ptr-x.base
        if not 0<=off<=x.size_of_headers-n:raise PatchError("Relocated metadata outside headers")
        return x.data[off:off+n]
    for field,n in ((0x164,16*before.num_libs),(0x170,u32(before.data,0x174))):
        if region(before,field,n)!=region(after,field,n):raise PatchError("Relocated metadata differs")
    for field in (0x168,0x16c):
        if u32(before.data,field)==0:
            if u32(after.data,field)!=0:raise PatchError("Null library pointer changed")
        elif region(before,field,16)!=region(after,field,16):raise PatchError("Library identity changed")
    for a,b in zip(before.sections,after.sections):
        if (a.name,a.flags,a.vaddr,a.vsize,a.raw_addr,a.raw_size)!=(b.name,b.flags,b.vaddr,b.vsize,b.raw_addr,b.raw_size):raise PatchError("Existing section mapping changed")
        if before.data[a.header_off+24:a.header_off+28]!=after.data[b.header_off+24:b.header_off+28] or before.data[a.header_off+36:a.header_off+56]!=after.data[b.header_off+36:b.header_off+56]:raise PatchError("Existing section reference count or digest changed")
    # Adjacent sections that share a page must still share their page counter.
    for a,b in zip(after.sections,after.sections[1:]):
        if (a.vaddr+a.vsize-1)//PAGE==b.vaddr//PAGE and u32(after.data,a.header_off+32)!=u32(after.data,b.header_off+28):raise PatchError("Shared page reference identity changed")
    s=after.sections[-1]
    if s.name!=name or s.flags!=7 or s.vsize!=length or s.raw_size!=length or s.raw_addr!=len(before.data) or s.vaddr%PAGE or s.raw_addr%PAGE or s.vaddr<align(max(a.vaddr+a.vsize for a in before.sections)) or after.section_bytes(s)!=bytes(length):raise PatchError("External section does not match request")
    return s

def allocate(path,helper,kind="code",size=4096,*,runner=None):
    """Return validated storage-only bytes, evidence, and exact undo journal.
    The helper is selected explicitly, not discovered on PATH or downloaded."""
    if kind not in ("code","data") or type(size)!=int or not 1<=size<=MAX_BYTES:raise PatchError("Invalid storage request")
    length=align(size);name=".xbtcod" if kind=="code" else ".xbtdat"
    src=Path(path);exe=Path(helper).resolve()
    if not exe.is_file() or exe.suffix.lower()!=".exe":raise PatchError("Choose a trusted XboxImageXploder.exe")
    if not src.is_file() or src.stat().st_size>256*MAX_BYTES:raise PatchError("Invalid input size")
    original=src.read_bytes();x=Xbe(original);first=validate(x)
    layout=preflight(x,name)
    if len(original)%PAGE or any(s.name==name for s in x.sections):raise PatchError("Requires aligned input and a new section name")
    # The external program appends at EOF but calculates the mapped raw
    # location from the last section. Refuse mismatches before invoking it.
    last=x.sections[-1]
    if align(last.raw_addr+last.raw_size)!=len(original) or last.vaddr+last.vsize!=max(s.vaddr+s.vsize for s in x.sections):raise PatchError("External allocator's last-section assumptions do not hold")
    # Never invoke on the original. No shell, visible console or shared
    # game directory. External executable is trusted by the user.
    invoke=runner or subprocess.run
    with tempfile.TemporaryDirectory(prefix="xbetune-xploder-") as td:
        p=Path(td)/"input.xbe";p.write_bytes(original)
        try:
            r=invoke([str(exe),str(p),name,str(length)],cwd=td,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60,check=False,**quiet_process_kwargs())
        except (OSError,subprocess.TimeoutExpired) as e:raise PatchError("External allocator failed or timed out") from e
        if r.returncode!=0 or p.stat().st_size!=len(original)+length:raise PatchError("External allocator did not produce the expected append")
        y=Xbe(p.read_bytes())
    s=compare(x,y,name,length)
    if u32(x.data,0x110)>=0x184:
        struct.pack_into("<I",y.data,0x180,u32(x.data,0x180))
    # External tool supplies RWX. Restrict final permissions to requested
    # role; refresh only the new section's digest and image extent.
    struct.pack_into("<I",y.data,s.header_off,6 if kind=="code" else 3)
    y.data[s.header_off+36:s.header_off+56]=section_digest(bytes(length))
    struct.pack_into("<I",y.data,0x10c,max(x.size_of_image,align(s.vaddr+s.vsize-x.base)))
    z=Xbe(y.data);validate(z)
    if z.size_of_image+x.base<s.vaddr+s.vsize:raise PatchError("New section outside image")
    evidence={"backend":"XboxImageXploder","author":"Grimdoomer","kind":kind,"requested_bytes":size,"mapped_bytes":length,"va":s.vaddr,"raw_offset":s.raw_addr,"quality":"UNVERIFIED",**layout}
    journal={"xbetune_journal":4,"kind":KIND,"source_sha256":sha(original),"patched_sha256":sha(z.data),"original_size":len(original),"original_header":original[:first].hex(),"header_extent":first}
    if first>MAX_HEADER:raise PatchError("Header journal exceeds limit")
    return bytes(z.data),evidence,journal

def restore(raw,j):
    if not isinstance(j,dict) or j.get("xbetune_journal")!=4 or j.get("kind")!=KIND or sha(raw)!=j.get("patched_sha256"):raise PatchError("External expansion journal identity differs")
    n,h=j.get("original_size"),j.get("header_extent")
    v=j.get("original_header")
    if type(n)!=int or type(h)!=int or not 0x178<=h<=min(MAX_HEADER,n) or not 0<len(raw)-n<=MAX_BYTES or not isinstance(v,str) or len(v)!=2*h:raise PatchError("Invalid rollback extent")
    try:header=bytes.fromhex(v)
    except ValueError as e:raise PatchError("Invalid rollback header") from e
    original=header+bytes(raw[h:n])
    if sha(original)!=j.get("source_sha256"):raise PatchError("Restored input hash differs")
    validate(Xbe(original))
    return original

def bundled_helper():
    root=Path(sys.executable).resolve().parent if getattr(sys,"frozen",False) else Path(__file__).resolve().parent.parent
    candidate=root/"tools"/"XboxImageXploder"/"XboxImageXploder.exe"
    if not candidate.is_file():return None
    return candidate.resolve()

def configured_helper(helper=None):
    p=helper or os.environ.get("XBETUNE_XPLODER","") or bundled_helper()
    if not p or not Path(p).is_file() or Path(p).suffix.lower()!=".exe":raise PatchError("Bundled XboxImageXploder unavailable; choose a trusted local executable")
    return Path(p).resolve()

def workspace(path,helper=None,*,runner=None,stopped=lambda:False):
    """Legacy storage-only control: 32 KiB per section (64 KiB total)."""
    return _workspace(path,helper,WORKSPACE_SECTION_BYTES,WORKSPACE_SECTION_BYTES,
                      runner=runner,stopped=stopped)

def shared_plan(parts,*,capacity=WORKSPACE_SECTION_BYTES):
    """Pack named reviewed payload components into a strict shared 32 KiB.

    Parts are (name, role, byte count); offsets are 16-byte aligned and
    section capacities are page-aligned. This is a layout plan, not a
    hook authorization or guest verification.
    """
    if not isinstance(parts,(list,tuple)) or not 2<=len(parts)<=64:
        raise PatchError("Provide bounded code and data components")
    if capacity not in (2*PAGE,WORKSPACE_SECTION_BYTES,WORKSPACE_BYTES):raise PatchError("Unsupported workspace capacity")
    offsets={"code":0,"data":0}; entries=[]; names=set()
    for item in parts:
        if not isinstance(item,(list,tuple)) or len(item)!=3:
            raise PatchError("Invalid shared workspace component")
        name,role,size=item
        if (not isinstance(name,str) or not 1<=len(name)<=64 or
            not name.isascii() or not all(c.isalnum() or c in "_-." for c in name)
            or name in names or role not in ("code","data")
            or type(size)!=int or not 1<=size<=capacity):
            raise PatchError("Invalid or duplicate shared workspace component")
        names.add(name)
        offset=(offsets[role]+15)&~15
        offsets[role]=offset+size
        entries.append({"name":name,"role":role,"offset":offset,"bytes":size})
    code,data=align(offsets["code"]),align(offsets["data"])
    if not code or not data or code+data>capacity:
        raise PatchError("Shared workspace exceeds selected capacity after page alignment")
    # Give remaining pages to writable storage; callers can reserve
    # additional named code components explicitly before allocation.
    data=capacity-code
    return {"capacity_bytes":capacity,"code_bytes":code,
            "data_bytes":data,"used_code_bytes":offsets["code"],
            "used_data_bytes":offsets["data"],"components":entries}

def shared_workspace(path,parts,helper=None,*,runner=None,stopped=lambda:False,capacity=WORKSPACE_SECTION_BYTES):
    """Allocate a bounded 8/32/64 KiB RX/RW workspace (32 KiB by default).

    All original bytes are recoverable. Return exact placed component VAs
    and raw offsets; the caller still needs independent hook/loader review.
    """
    plan=shared_plan(parts,capacity=capacity)
    raw,e,j=_workspace(path,helper,plan["code_bytes"],plan["data_bytes"],
                       runner=runner,stopped=stopped)
    x=Xbe(raw); sections=dict(zip(("code","data"),x.sections[-2:]))
    placed=[]
    for item in plan["components"]:
        sec=sections[item["role"]];off=item["offset"];n=item["bytes"]
        va=sec.vaddr+off;pos=sec.raw_addr+off
        if (off%16 or off+n>min(sec.vsize,sec.raw_size) or
            x.section_of_va(va)!=sec or x.read_va(va,n)!=bytes(n) or
            x.va_to_off(va)!=pos):
            raise PatchError("Shared component mapping differs")
        placed.append({**item,"va":va,"raw_offset":pos})
    return raw,{**e,"kind":"shared-workspace","layout":{**plan,"components":placed},
                "section_placement_verified":True,"guest_verified":False},j

def _workspace(path,helper,code_bytes,data_bytes,*,runner=None,stopped=lambda:False):
    helper=configured_helper(helper);src=Path(path)
    if not src.is_file() or src.stat().st_size>256*MAX_BYTES:raise PatchError("Invalid input size")
    if (code_bytes%PAGE or data_bytes%PAGE or min(code_bytes,data_bytes)<PAGE
        or code_bytes+data_bytes>WORKSPACE_BYTES):
        raise PatchError("Invalid workspace section capacity")
    total=code_bytes+data_bytes
    original=src.read_bytes();x=Xbe(original);first=validate(x)
    if first>MAX_HEADER or any(s.name in (".xbtcod",".xbtdat") for s in x.sections):raise PatchError("Unsupported header or existing XBETune workspace")
    if stopped():raise PatchError("Cancelled")
    with tempfile.TemporaryDirectory(prefix="xbetune-workspace-") as td:
        p=Path(td)/"workspace.xbe";p.write_bytes(original)
        raw,c,_=allocate(p,helper,"code",code_bytes,runner=runner)
        if stopped():raise PatchError("Cancelled")
        p.write_bytes(raw)
        raw,d,_=allocate(p,helper,"data",data_bytes,runner=runner)
    if stopped() or src.read_bytes()!=original:raise PatchError("Cancelled or source changed")
    y=Xbe(raw)
    if len(raw)-len(original)!=total or y.num_sections!=x.num_sections+2 or y.data[first:len(original)]!=original[first:]:raise PatchError("Workspace extent differs")
    if [(s.name,s.flags,s.raw_size,s.vsize) for s in y.sections[-2:]]!=[(".xbtcod",6,code_bytes,code_bytes),(".xbtdat",3,data_bytes,data_bytes)]:raise PatchError("Workspace roles differ")
    j={"xbetune_journal":4,"kind":KIND,"source_sha256":sha(original),"patched_sha256":sha(raw),"original_size":len(original),"original_header":original[:first].hex(),"header_extent":first}
    if restore(raw,j)!=original:raise PatchError("Workspace rollback differs")
    return raw,{"backend":"XboxImageXploder","author":"Grimdoomer","kind":"workspace","mapped_bytes":total,"code_bytes":code_bytes,"data_bytes":data_bytes,"sections":[c,d],"quality":"UNVERIFIED"},j

def export(path,out,helper=None,kind="workspace",size=32768,*,runner=None,stopped=lambda:False):
    p=Path(path);out=Path(out);jp=Path(str(out)+".xbetune-patch.json")
    if out.suffix.lower()!=".xbe" or out.resolve()==p.resolve() or out.exists() or jp.exists():raise PatchError("Choose a new output XBE")
    helper=configured_helper(helper)
    raw,e,j=workspace(p,helper,runner=runner,stopped=stopped) if kind=="workspace" else allocate(p,helper,kind,size,runner=runner)
    if stopped():raise PatchError("Cancelled")
    if restore(raw,j)!=p.read_bytes():raise PatchError("Source changed or rollback verification failed")
    created=[]
    try:
        with out.open("xb") as f:created.append(out);f.write(raw)
        with jp.open("x",encoding="utf-8") as f:created.append(jp);json.dump(j,f,indent=2)
        if sha(out.read_bytes())!=j["patched_sha256"]:raise PatchError("Output readback differs")
    except Exception:
        for v in reversed(created):v.unlink()
        raise
    return e
