"""Conservative structural workbench for experimental runtime patches.

Never move an existing thunk slot. A reviewed section-table copy may
extend the mapped header into verified zero-filled header slack. No
original section content or file offsets are moved.
Static zero padding alone is not proof of unused storage.
"""
import struct
from .xbe import Xbe,ENTRY_KEYS
from .patch import PatchError
from .runtime_graphics import checked_session,section_digest
from .patch import Recipe

def _align(n):return (n+4095)&~4095

def _zero_run(x,va,limit):
    sec=x.section_of_va(va)
    if sec is not None:limit=min(limit,sec.vaddr+min(sec.vsize,sec.raw_size)-va)
    elif x.base<=va<x.base+x.size_of_headers:limit=min(limit,x.base+x.size_of_headers-va)
    else:return 0
    if limit<=0:return 0
    raw=x.read_va(va,limit)
    if raw is None or len(raw)!=limit:return 0
    return next((i for i,b in enumerate(raw) if b),len(raw))

def thunk_end(x):
    """Reject malformed, unmapped or non-ordinal thunk entries."""
    for i in range(1024):
        va=x.thunk_addr+4*i
        raw=x.read_va(va,4)
        if raw is None or len(raw)!=4:raise PatchError("Kernel thunk table is not fully backed")
        value=struct.unpack("<I",raw)[0]
        if value==0:return va,i
        if not value&0x80000000 or not 1<=value&0x7fffffff<=378:
            raise PatchError("Unsupported kernel thunk entry")
    raise PatchError("Kernel thunk table has no bounded terminator")

def inspect(x):
    end=x.sections_addr+56*x.num_sections
    table_pad=_zero_run(x,end,56*4)
    if not x.sections:return {"structure_error":"No mapped sections","new_section_review_required":True,"thunk_extension_review_required":True}
    last=max(x.sections,key=lambda s:s.vaddr)
    report={"section_header_tail_zero_bytes":table_pad,"section_header_tail_slots":table_pad//56,
            "last_section":last.name,"last_section_writable":last.writable,
            "last_section_executable":last.executable,"last_section_flags":last.flags,
            "last_section_ends_at_eof":last.raw_addr+last.raw_size==len(x.data),
            "new_section_review_required":True,"thunk_extension_review_required":True}
    options={}
    for n in (1,2,3):
        try:options[str(n)]=header_copy_plan(x,n)
        except PatchError as exc:options[str(n)]={"eligible":False,"reason":str(exc)}
    report["header_copy_options"]=options
    report["header_copy_plan"]=options["2"]
    try:report["inplace_section_plan"]=inplace_section_plan(x,2)
    except PatchError as exc:report["inplace_section_plan"]={"eligible":False,"reason":str(exc)}
    try:
        from .xploder_adapter import preflight
        report["external_allocator_preflight"]={"eligible":True,**preflight(x)}
    except PatchError as exc:report["external_allocator_preflight"]={"eligible":False,"reason":str(exc)}
    try:
        va,count=thunk_end(x);pad=_zero_run(x,va,4096)
        report.update({"thunk_terminator_va":va,"thunk_count":count,
                       "thunk_zero_bytes_including_terminator":pad,
                       "possible_extra_thunks":max(0,pad//4-1)})
    except PatchError as exc:report["thunk_error"]=str(exc)
    return report

def extend_imports(x,analysis,ordinals,*,reviewed=False):
    """Append only inside reviewed contiguous zero padding at original end."""
    if not reviewed:raise PatchError("Review of unused thunk padding is required")
    requested=list(dict.fromkeys(ordinals))
    if not requested or len(requested)>32 or any(type(i)!=int or not 1<=i<=378 for i in requested):
        raise PatchError("Invalid requested kernel imports")
    missing=[i for i in requested if i not in x.kernel_imports.values()]
    if not missing:return Xbe(bytes(x.data))
    start,count=thunk_end(x)
    if count+len(missing)>=1024:raise PatchError("Kernel import limit exceeded")
    needed=4*(len(missing)+1)
    if _zero_run(x,start,needed)!=needed:raise PatchError("No contiguous thunk padding; relocation required")
    end=start+needed
    if any(start<=a<end for a in list(analysis.xrefs)+list(getattr(analysis,"branch_destinations",()))):
        raise PatchError("Thunk padding has discovered references")
    if any(start<f.va+f.size and f.va<end for f in analysis.funcs.values()):
        raise PatchError("Thunk padding overlaps a discovered function")
    payload=struct.pack("<"+"I"*(len(missing)+1),*[0x80000000|i for i in missing],0)
    session=checked_session(x,[Recipe("runtime-extend-thunks","Append reviewed imports",start,bytes(needed),payload)])
    # PatchSession changes bytes in-place; cached parsed imports are stale.
    changed=Xbe(bytes(session.xbe.data))
    expected={**x.kernel_imports,**{start+4*i:v for i,v in enumerate(missing)}}
    if changed.kernel_imports!=expected or changed.thunk_addr!=x.thunk_addr:
        raise PatchError("Existing kernel import slots changed")
    return changed

def append_section(x,name,size,metadata_va,*,executable=False,writable=False,reviewed=False):
    """Allocate an independent page-aligned preloaded section.

    Explicit research review must establish unused header slots, metadata
    storage, and absence of hidden references. The existing table stays
    at its original address; insufficient contiguous header space blocks
    this operation. No header relocation or arbitrary file overlay moves.
    """
    if not reviewed:raise PatchError("Review of unused section header and metadata space required")
    if type(size)!=int or not 1<=size<=65536 or executable==writable:
        raise PatchError("Specify one bounded code or data section")
    if not isinstance(name,str) or not 1<=len(name)<=8 or any(c not in ".abcdefghijklmnopqrstuvwxyz0123456789_" for c in name):
        raise PatchError("Invalid new section name")
    if any(s.name.casefold()==name.casefold() for s in x.sections):raise PatchError("Section name already exists")
    if x.build_type not in ENTRY_KEYS or not x.sections or x.num_sections>=1024:
        raise PatchError("Unsupported section layout")
    header=x.sections_addr+56*x.num_sections
    if not x.base+0x178<=header or header+56>x.base+x.size_of_headers or _zero_run(x,header,56)!=56:
        raise PatchError("No contiguous section header slot")
    # name followed by two independent 16-bit shared-page counters.
    namebytes=name.encode("ascii")+b"\0";counter=(len(namebytes)+1)&~1
    meta_size=counter+4
    if metadata_va%2 or not x.base+0x178<=metadata_va or metadata_va+meta_size>x.base+x.size_of_headers or _zero_run(x,metadata_va,meta_size)!=meta_size:
        raise PatchError("No reviewed zero-filled header metadata space")
    if metadata_va<header+56 and x.sections_addr<metadata_va+meta_size:
        raise PatchError("Metadata overlaps section table")
    if x.cert_addr and metadata_va<x.cert_addr+0x1d0 and x.cert_addr<metadata_va+meta_size:
        raise PatchError("Metadata overlaps certificate")
    if x.libs_addr and metadata_va<x.libs_addr+x.num_libs*16 and x.libs_addr<metadata_va+meta_size:
        raise PatchError("Metadata overlaps library table")
    raw_ends=[s.raw_addr+s.raw_size for s in x.sections if s.raw_size]
    if not raw_ends or max(raw_ends)>len(x.data) or any(x.data[max(raw_ends):]):
        raise PatchError("Original file contains a nonzero trailing overlay or invalid raw extent")
    for s in x.sections:
        if s.vaddr<x.base or s.vsize<0 or s.raw_size>s.vsize or (s.raw_size and s.raw_addr<x.size_of_headers):
            raise PatchError("Unsupported original section extent")
    va=_align(max(x.base+x.size_of_image,max(s.vaddr+s.vsize for s in x.sections)))
    raw=_align(len(x.data));size=_align(size)
    if va+size>0x7fff0000 or raw+size>256*1024*1024:raise PatchError("New section exceeds address or file limits")
    data=bytearray(x.data);data.extend(bytes(raw+size-len(data)))
    meta=metadata_va-x.base;data[meta:meta+len(namebytes)]=namebytes
    flags=2|(4 if executable else 1)
    h=header-x.base
    struct.pack_into("<9I",data,h,flags,va,size,raw,size,metadata_va,0,metadata_va+counter,metadata_va+counter+2)
    data[h+36:h+56]=section_digest(bytes(size))
    struct.pack_into("<I",data,0x11c,x.num_sections+1)
    struct.pack_into("<I",data,0x10c,va+size-x.base)
    out=Xbe(data)
    if out.kernel_imports!=x.kernel_imports or out.entry_point!=x.entry_point or out.sections[:-1]!=x.sections:
        raise PatchError("Existing XBE structure changed")
    new=out.sections[-1]
    if (new.name,new.vaddr,new.raw_addr,new.vsize,new.writable,new.executable)!=(name,va,raw,size,writable,executable):
        raise PatchError("New section validation failed")
    return out,va


def header_copy_plan(x,extra_slots=2):
    """Plan a table copy only in zero padding between declared header end
    and first raw/virtual section. No new file shift or section relocation.
    The plan is evidence of available bytes, not proof of absent references.
    """
    if type(extra_slots)!=int or not 1<=extra_slots<=4 or not x.sections or x.num_sections+extra_slots>1024 or x.build_type not in ENTRY_KEYS:
        raise PatchError("Unsupported section table layout")
    if not x.base==0x10000 or not 0x178<=x.size_of_headers<=len(x.data):
        raise PatchError("Unsupported header bounds")
    old=x.sections_addr-x.base
    oldend=old+56*x.num_sections
    if not 0x178<=old<oldend<=x.size_of_headers:
        raise PatchError("Original table not fully mapped in headers")
    raw=[s.raw_addr for s in x.sections if s.raw_size]
    if not raw:raise PatchError("No file-backed sections")
    limit=min(min(raw),min(s.vaddr-x.base for s in x.sections),len(x.data))
    if limit<x.size_of_headers:raise PatchError("Section overlaps declared header")
    start=(x.size_of_headers+15)&~15
    end_table=start+56*(x.num_sections+extra_slots)
    meta=(end_table+15)&~15
    end=meta+16*extra_slots
    if end>limit or any(x.data[x.size_of_headers:end]):
        raise PatchError("Insufficient zero-filled header slack for table copy")
    return {"eligible":True,"table_va":x.base+start,"old_table_va":x.sections_addr,
            "old_table_bytes":56*x.num_sections,"new_header_size":end,"extra_slots":extra_slots,
            "metadata_vas":[x.base+meta+16*i for i in range(extra_slots)],"review_required":True}

def relocate_section_table(x,analysis,extra_slots=2,*,reviewed=False):
    """Reviewed copy into previously unmapped header slack. Old table bytes
    stay intact. A loader follows sections_addr; programs that independently
    cache or reference old table entries still require manual review.
    """
    if not reviewed:raise PatchError("Explicit section-table relocation review required")
    plan=header_copy_plan(x,extra_slots)
    lo=x.sections_addr;hi=lo+plan["old_table_bytes"]
    start=plan["table_va"];end=x.base+plan["new_header_size"]
    if any(lo<=ref<hi or x.base+x.size_of_headers<=ref<end for ref in list(analysis.xrefs)+list(getattr(analysis,"branch_destinations",()))):
        raise PatchError("Discovered reference to old table or new header storage")
    if any(f.va<end and x.base+x.size_of_headers<f.va+f.size for f in analysis.funcs.values()):
        raise PatchError("New header storage overlaps discovered function")
    # Guard known header-owned pointers, including section name and shared
    # counters. Review is still required for opaque data and hidden uses.
    for off in (0x118,0x12c,0x14c,0x150,0x154,0x15c,0x164,0x168,0x16c,0x170):
        ptr=struct.unpack_from("<I",x.data,off)[0]
        if lo<=ptr<hi or x.base+x.size_of_headers<=ptr<end:
            raise PatchError("Header metadata points into old table or new storage")
    for s in x.sections:
        for off in (20,28,32):
            ptr=struct.unpack_from("<I",x.data,s.header_off+off)[0]
            if lo<=ptr<hi or x.base+x.size_of_headers<=ptr<end:
                raise PatchError("Section metadata points into old table or new storage")
    # Original raw and virtual section extents remain identical.
    data=bytearray(x.data)
    old=lo-x.base;new=start-x.base;n=plan["old_table_bytes"]
    data[new:new+n]=data[old:old+n]
    struct.pack_into("<I",data,0x108,plan["new_header_size"])
    struct.pack_into("<I",data,0x120,start)
    y=Xbe(data)
    def identity(s):return (s.index,s.name,s.flags,s.vaddr,s.vsize,s.raw_addr,s.raw_size)
    if [identity(s) for s in y.sections]!=[identity(s) for s in x.sections] or y.kernel_imports!=x.kernel_imports or y.entry_point!=x.entry_point:
        raise PatchError("Relocated table changed original executable identity")
    if any(y.section_bytes(s)!=x.section_bytes(t) for s,t in zip(y.sections,x.sections)) or y.cert!=x.cert or y.libs!=x.libs or y.tls_addr!=x.tls_addr:
        raise PatchError("Relocated table changed original section or metadata content")
    return y,plan


def inplace_section_plan(x,extra_slots=2):
    """Use existing zero table slots and extend only the mapped metadata
    area into verified zero header slack. Never move any existing field.
    """
    if type(extra_slots)!=int or not 1<=extra_slots<=4 or not x.sections or x.num_sections+extra_slots>1024 or x.build_type not in ENTRY_KEYS:
        raise PatchError("Unsupported section table layout")
    if x.base!=0x10000 or not 0x178<=x.size_of_headers<=len(x.data):raise PatchError("Unsupported header bounds")
    table_end=x.sections_addr+56*x.num_sections
    if x.sections_addr<x.base+0x178 or table_end+56*extra_slots>x.base+x.size_of_headers or _zero_run(x,table_end,56*extra_slots)!=56*extra_slots:
        raise PatchError("Insufficient existing section table slots")
    raw=[s.raw_addr for s in x.sections if s.raw_size]
    if not raw:raise PatchError("No file-backed sections")
    limit=min(min(raw),min(s.vaddr-x.base for s in x.sections),len(x.data))
    meta=(x.size_of_headers+15)&~15
    end=meta+16*extra_slots
    if end>limit or any(x.data[x.size_of_headers:end]):
        raise PatchError("Insufficient zero-filled metadata slack")
    return {"eligible":True,"table_va":x.sections_addr,"new_header_size":end,"extra_slots":extra_slots,
            "metadata_vas":[x.base+meta+16*i for i in range(extra_slots)],"review_required":True}

def reserve_inplace_headers(x,analysis,extra_slots=2,*,reviewed=False):
    if not reviewed:raise PatchError("Explicit in-place header expansion review required")
    p=inplace_section_plan(x,extra_slots)
    spans=[(x.sections_addr+56*x.num_sections,x.sections_addr+56*(x.num_sections+extra_slots)),
           (x.base+x.size_of_headers,x.base+p["new_header_size"])]
    def overlaps(a,b):return any(a<hi and lo<b for lo,hi in spans)
    if any(overlaps(va,va+1) for va in list(analysis.xrefs)+list(getattr(analysis,"branch_destinations",()))) or any(overlaps(f.va,f.va+f.size) for f in analysis.funcs.values()):
        raise PatchError("New section header storage has discovered references")
    for off in (0x118,0x12c,0x14c,0x150,0x154,0x15c,0x164,0x168,0x16c,0x170):
        ptr=struct.unpack_from("<I",x.data,off)[0]
        if overlaps(ptr,ptr+1):raise PatchError("Existing metadata points into new storage")
    for sec in x.sections:
        for off in (20,28,32):
            ptr=struct.unpack_from("<I",x.data,sec.header_off+off)[0]
            if overlaps(ptr,ptr+1):raise PatchError("Existing section metadata points into new storage")
    data=bytearray(x.data)
    struct.pack_into("<I",data,0x108,p["new_header_size"])
    y=Xbe(data)
    if y.sections!=x.sections or y.kernel_imports!=x.kernel_imports or y.entry_point!=x.entry_point:
        raise PatchError("Original executable identity changed")
    return y,p
