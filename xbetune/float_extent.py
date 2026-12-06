"""Find literal float extent pairs in a checked screen-object constructor family.

A float pair, even with a tag such as FADE, does not establish a GPU render
target or active effect. Keep exact local sites and constructor semantics
separate from global constants. No writes or automatic patch eligibility.
"""
import math,re,struct

MAX_BYTES=32*1024*1024
MAX_WINDOWS=2048
MAX_ROWS=64
# Constructor prologue and stack argument transfer into object records.
PROLOGUE=bytes.fromhex("535557")
TRANSFER=bytes.fromhex("8b4c242c894e208b5424308956248b4c24348948048b542438895008")
PAIR=re.compile(rb"\x68(.{4})\x68(.{4})",re.S)
TAG=re.compile(rb"\x68([A-Z0-9]{4})(?:.{0,18}?)\xe8(.{4})",re.S)
# Three zero or register pushes with explicit ESI object selection, optional
# global result store. This deliberately excludes unknown stack layouts.
TAIL=re.compile(rb"(?:\x6a\x00\x6a\x00\x8b\xf0\x6a\x00|\x6a\x00\x6a\x00\x6a\x00\x8b\xf3|\x57\x57\x57\x8b\xf0\xa3.{4})\xe8(.{4})",re.S)
DIMS={(640.,480.),(720.,480.),(1280.,720.),(640.,576.),(720.,576.),(1920.,1080.)}

def inspect(x,res,*,cancel=lambda:False):
    out={"leads":[],"truncated":False,"patch_eligible":False}
    total=0;windows=0;cache={}
    def decoded(at,n,m):
        if at not in cache:
            rows=res.disasm_function(at)
            cache[at]=any(a==at and k==n and op==m for a,k,op,_ in rows)
        return cache[at]
    for sec in getattr(x,"sections",()):
        if cancel():out["truncated"]=True;break
        if not sec.executable or not sec.flags&2:continue
        n=min(sec.vsize,sec.raw_size);total+=n
        if total>MAX_BYTES:out["truncated"]=True;break
        raw=x.read_va(sec.vaddr,n) or b""
        for m in PAIR.finditer(raw):
            h,w=(struct.unpack("<f",v)[0] for v in m.groups())
            if (w,h) not in DIMS:continue
            windows+=1
            if windows>MAX_WINDOWS or cancel() or len(out["leads"])>=MAX_ROWS:
                out["truncated"]=True;return out
            tail=TAIL.match(raw,m.end())
            if not tail:continue
            at=sec.vaddr+m.start();call=sec.vaddr+tail.end()-5
            dest=call+5+struct.unpack("<i",tail.group(1))[0]
            ds=x.section_of_va(dest)
            if not ds or not ds.executable or not ds.flags&2 or dest+128>ds.vaddr+min(ds.vsize,ds.raw_size):continue
            body=x.read_va(dest,128) or b""
            off=body.find(TRANSFER)
            if not body.startswith(PROLOGUE) or off<0 or not decoded(dest+off,4,"mov"):continue
            if not decoded(at,5,"push") or not decoded(at+5,5,"push") or not decoded(call,5,"call"):continue
            # Tag is context only: require a decoded push and call in the
            # same function when the function map is available.
            tag=None;owner=res.func_at(at) if hasattr(res,"func_at") else None
            lo=max(0,m.start()-64)
            for t in TAG.finditer(raw,lo,m.start()):
                tv=sec.vaddr+t.start();tc=sec.vaddr+t.end()-5
                if owner is None or not owner.va<=tv<tc<at:continue
                if decoded(tv,5,"push") and decoded(tc,5,"call"):
                    tag=t.group(1).decode("ascii")[::-1]
            out["leads"].append({"width":int(w),"height":int(h),"width_immediate_va":at+6,
                    "height_immediate_va":at+1,"constructor_call_va":call,"constructor_va":dest,
                    "tag_context":tag,"extent_transfer_verified":True,
                    "runtime_owner_verified":False,"gpu_allocation_verified":False,
                    "patch_eligible":False})
    return out
