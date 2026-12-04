"""Reproducible storage-only XBE expansion control.

Extends the existing final section without changing permissions, entry point,
imports, existing virtual addresses or raw offsets. No executable payload
is installed. Extra pages are a nominal loader cost, not measured free RAM.
This control is deliberately separate from HD patch evidence.
"""
import hashlib,struct,json
from pathlib import Path
from .xbe import Xbe
from .patch import PatchError
from .runtime_graphics import expand_tail

STAGE="storage-expansion-control"
PAGE=4096
MAX_EXTRA=16384
MAX_APPEND=65536

def _pages(n):return (n+PAGE-1)//PAGE

def _sha(raw):return hashlib.sha256(raw).hexdigest()

def layout(x):
    """Check original mapping, including malformed/overlapping ranges."""
    if x.base!=0x10000 or not 0x178<=x.size_of_headers<=len(x.data) or not x.sections or x.num_sections!=len(x.sections):raise PatchError("Unsupported image header layout")
    table=x.sections_addr-x.base
    if table<0x178 or table+56*len(x.sections)>x.size_of_headers:raise PatchError("Invalid section table")
    if x.size_of_image< x.size_of_headers or x.size_of_image>0x7fff0000:raise PatchError("Invalid image size")
    virtual=[];raw=[]
    for s in x.sections:
        if s.vsize<=0 or s.vaddr<x.base+x.size_of_headers or s.vaddr+s.vsize>x.base+x.size_of_image or s.raw_size>s.vsize:raise PatchError("Invalid or unsupported original virtual extent")
        if s.raw_size:
            if s.raw_addr<x.size_of_headers or s.raw_addr+s.raw_size>len(x.data):raise PatchError("Invalid original raw extent")
            raw.append((s.raw_addr,s.raw_addr+s.raw_size))
        virtual.append((s.vaddr,s.vaddr+s.vsize))
    for ranges in (raw,virtual):
        ranges.sort()
        if any(a[1]>b[0] for a,b in zip(ranges,ranges[1:])):raise PatchError("Overlapping original section ranges")
    entry=x.section_of_va(x.entry_point)
    if x.build_type not in ("retail","debug") or not entry or not entry.executable or x.read_va(x.entry_point,1) is None:raise PatchError("Unsupported original entry point")

def plan(x,extra=4096):
    layout(x)
    if type(extra)!=int or not 256<=extra<=MAX_EXTRA:raise PatchError("Storage control requires 256 to 16384 bytes")
    s=max(x.sections,key=lambda t:t.vaddr)
    if s.executable==s.writable:raise PatchError("Final section must be executable-only or writable-only storage")
    if not s.raw_size or s.flags&~7:raise PatchError("Unsupported final section flags")
    start=(s.vsize+15)&~15
    append=start+extra-s.raw_size
    if not 0<append<=MAX_APPEND:raise PatchError("Final section has excessive zero-fill or unsupported growth")
    y,va=expand_tail(x,s.index,extra)
    layout(y)
    t=y.sections[s.index]
    if y.entry_point!=x.entry_point or y.kernel_imports!=x.kernel_imports or y.build_type!=x.build_type or y.cert!=x.cert or y.libs!=x.libs:raise PatchError("Expanded image identity changed")
    if len(y.data)!=len(x.data)+append or va!=s.vaddr+start or y.read_va(va,extra)!=bytes(extra):raise PatchError("Expanded storage mapping differs")
    for a,b in zip(x.sections,y.sections):
        if a.index!=s.index and a!=b:raise PatchError("Unrelated section mapping changed")
        if (a.flags,a.vaddr,a.raw_addr,a.name)!=(b.flags,b.vaddr,b.raw_addr,b.name) or x.section_bytes(a)!=y.section_bytes(b)[:a.raw_size]:raise PatchError("Original section bytes or permissions changed")
    cost=(_pages(t.vsize)-_pages(s.vsize))*PAGE
    if cost<0 or cost>MAX_EXTRA+PAGE:raise PatchError("Unsupported nominal page growth")
    evidence={"kind":"code" if s.executable else "data","requested_bytes":extra,"file_growth_bytes":append,"nominal_added_page_bytes":cost,
        "original_virtual_bytes":s.vsize,"expanded_virtual_bytes":t.vsize}
    j={"xbetune_journal":2,"kind":STAGE,"source_sha256":x.sha256(),"patched_sha256":y.sha256(),"original_size":len(x.data),
       "section_index":s.index,"extra":extra,"original_image_size":x.size_of_image,"original_virtual_size":s.vsize,"original_raw_size":s.raw_size,
       "original_digest":bytes(x.data[s.header_off+36:s.header_off+56]).hex()}
    return y,va,evidence,j

def restore(patched,j):
    """Verify exact expansion and original SHA, then return original bytes.
    No arbitrary offset edits or decompression from untrusted journals.
    """
    if not isinstance(j,dict) or j.get("xbetune_journal")!=2 or j.get("kind")!=STAGE:raise PatchError("Unsupported structural journal")
    if _sha(patched)!=j.get("patched_sha256"):raise PatchError("Expanded executable hash differs from journal")
    x=Xbe(patched);layout(x)
    keys=("original_size","section_index","extra","original_image_size","original_virtual_size","original_raw_size")
    if any(type(j.get(k))!=int for k in keys):raise PatchError("Invalid structural journal fields")
    n,i,extra,image,vs,rs=(j[k] for k in keys)
    if not 0<=i<len(x.sections) or not 0<n<len(patched) or len(patched)-n>MAX_APPEND or not 256<=extra<=MAX_EXTRA:raise PatchError("Invalid expansion extent")
    s=x.sections[i]
    if not 0<rs<=vs<s.vsize or n!=s.raw_addr+rs or any(v>0xffffffff or v<0 for v in (image,vs,rs)):raise PatchError("Invalid original extent")
    try:digest=bytes.fromhex(j.get("original_digest",""))
    except (TypeError,ValueError):raise PatchError("Invalid original section digest")
    if len(digest)!=20:raise PatchError("Invalid original section digest")
    data=bytearray(patched[:n])
    struct.pack_into("<I",data,0x10c,image)
    struct.pack_into("<I",data,s.header_off+8,vs);struct.pack_into("<I",data,s.header_off+16,rs)
    data[s.header_off+36:s.header_off+56]=digest
    if _sha(data)!=j.get("source_sha256"):raise PatchError("Restored original hash differs")
    y,_,_,expected=plan(Xbe(data),extra)
    if y.data!=patched or expected!=j:raise PatchError("Expansion cannot be independently reproduced")
    return bytes(data)

def clean(v):
    if not isinstance(v,dict) or v.get("kind") not in ("code","data"):return None
    keys=("requested_bytes","file_growth_bytes","nominal_added_page_bytes","original_virtual_bytes","expanded_virtual_bytes")
    if any(type(v.get(k))!=int for k in keys):return None
    e,g,c,a,b=(v[k] for k in keys)
    if not (256<=e<=MAX_EXTRA and e<=g<=MAX_APPEND and 0<a<b<0x80000000 and b==(a+15)//16*16+e and c==(_pages(b)-_pages(a))*PAGE and 0<=c<=MAX_EXTRA+PAGE):return None
    return {"kind":v["kind"],**{k:v[k] for k in keys}}

def export(x,out,extra=4096):
    out=Path(out)
    journal=Path(str(out)+".xbetune-patch.json")
    if x.path and out.resolve()==Path(x.path).resolve():raise PatchError("Original is read-only")
    if out.exists() or journal.exists():raise PatchError("Output already exists")
    y,va,evidence,j=plan(x,extra)
    created=[]
    try:
        with out.open("xb") as f:created.append(out);f.write(y.data)
        with journal.open("x",encoding="utf-8") as f:created.append(journal);json.dump(j,f,indent=2)
        if restore(out.read_bytes(),j)!=bytes(x.data):raise PatchError("Expansion readback differs")
    except Exception:
        for p in reversed(created):p.unlink()
        raise
    return y,va,evidence,j

def verify_output(path,manifest):
    path=Path(path);jp=Path(str(path)+".xbetune-patch.json")
    if path.is_symlink() or jp.is_symlink() or jp.stat().st_size>16384:raise PatchError("Invalid structural test files")
    j=json.loads(jp.read_text(encoding="utf-8"))
    original=restore(path.read_bytes(),j)
    _,_,evidence,_=plan(Xbe(original),j["extra"])
    if j["source_sha256"]!=manifest.get("source_sha256") or j["patched_sha256"]!=manifest.get("patched_sha256") or evidence!=clean(manifest.get("storage_expansion")):raise PatchError("Storage test manifest differs")
    return evidence
