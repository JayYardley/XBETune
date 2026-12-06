"""Conservative FMV allocation discovery and offline evidence interpretation.

A dedicated decoder section provides scope, not proof of allocator ownership.
Recognize an exact relocated XMV streaming layout only when the allocation,
two half-addresses and matching release path can all be reconstructed.
No blind double-buffer reduction, deletion of a decoder or memory-free calls.
"""
import re,struct

MAX_SECTION=4*1024*1024
MAX_LEADS=64
VIDEO_SECTIONS={"XMV","WMADEC","WMVDEC","BINK","BINKXBOX"}
# First buffer size, flags and decoded allocator call.
HEADER_RELEASE=re.compile(rb"\x8b\x46\x04\x8b\x7e\x08\x68(.{4})\x56\x89\x45\x08\xe8(.{4})",re.S)
HEADER=re.compile(rb"\x68(.{4})\xbf(.{4})\x57\xe8(.{4})\x8b\xf0\x3b\xf3",re.S)
# File-provided half extent in EDI, flag selector, 2*extent allocation,
# NULL check and subsequent recording of extent/base/second-half pointers.
DOUBLE=re.compile(rb"\x8b\x45\xf8\xc1\xe0\x1f\x0d(.{4})\x50\x8d\x04\x3f\x50\xe8(.{4})\x8b\xf0\x3b\xf3\x74.",re.S)
LAYOUT=bytes.fromhex("8b4dfc89b9800000008b4dfc89b1840000008b4dfc03fe897938")
RELEASE=re.compile(rb"\x8b\x46\x10\x3b\xc3\xbf(.{4})\x74.\x8b\x4e\x14\xc1\xe1\x1f\x0b\xcf\x51\x50\xe8(.{4})",re.S)
# Workspaces derived from macroblock dimensions, not safe literal capacities.
WORKSPACE=re.compile(rb"\x8d\x34\x40\xc1\xe6\x08\x68(.{4})\x8d\x04\x0e\x50\x89\x4d\xf8\xe8(.{4})\x85\xc0",re.S)

def word(raw):return struct.unpack("<I",raw)[0]
def target(call,raw):return call+5+struct.unpack("<i",raw)[0]

def decoded_call(x,res,va,dest):
    raw=x.read_va(va,5)
    if not raw or len(raw)!=5 or raw[0]!=0xe8 or target(va,raw[1:])!=dest:return False
    sec=x.section_of_va(dest)
    return bool(sec and sec.executable and sec.flags&2 and any(a==va and n==5 and m=="call" for a,n,m,_ in res.disasm_function(va)))

def unwrap(x,va):
    """One verified file-backed direct jump, not an indirect import guess."""
    sec=x.section_of_va(va)
    if not sec or not sec.executable or not sec.flags&2:return None
    raw=x.read_va(va,5)
    if not raw or len(raw)!=5:return None
    if raw[0]!=0xe9:return va
    dest=target(va,raw[1:])
    s=x.section_of_va(dest)
    return dest if s and s.executable and s.flags&2 else None

def wrapper_pair(x,alloc,release):
    a,b=unwrap(x,alloc),unwrap(x,release)
    if a is None or b is None:return False
    # Two argument wrapper: allocation size + flags, then corresponding
    # free wrapper uses the same flag high bit to select the family.
    # Exact code shape excludes unrelated generic two-argument APIs.
    aa=x.read_va(a,0xa0) or b""
    bb=x.read_va(b,24) or b""
    return (aa.startswith(bytes.fromhex("558bec568b750c85f679"))
            and bytes.fromhex("ff7508c1ee1883e64056e8") in aa
            and bytes.fromhex("8bc25e5dc20800") in aa
            and bb.startswith(bytes.fromhex("f644240b80ff7424047407e8"))
            and (x.read_va(b+23,3) or b"")==b"\xc2\x08\x00")

def summary(x,res):
    sections=[];leads=[];truncated=False
    for sec in getattr(x,"sections",()):
        name=sec.name.upper()
        if name not in VIDEO_SECTIONS:continue
        sections.append({"name":sec.name,"va":sec.vaddr,"bytes":sec.vsize,"preloaded":bool(sec.flags&2)})
        if not sec.executable or not sec.flags&2:continue
        size=min(sec.vsize,sec.raw_size)
        if size>MAX_SECTION:truncated=True;continue
        raw=x.read_va(sec.vaddr,size) or b""
        # All specialized patterns below are XMV-specific; other video
        # libraries remain inventory-only until a separate proof exists.
        if name!="XMV":continue
        for m in DOUBLE.finditer(raw):
            call=sec.vaddr+m.end()-11
            alloc=target(call,m.group(2))
            if not decoded_call(x,res,call,alloc):continue
            at=raw.find(LAYOUT,m.end(),min(len(raw),m.end()+160))
            if at<0:continue
            release=[]
            for r in RELEASE.finditer(raw):
                rc=sec.vaddr+r.end()-5;dest=target(rc,r.group(2))
                if r.group(1)==m.group(1) and decoded_call(x,res,rc,dest) and wrapper_pair(x,alloc,dest):
                    release.append((rc,dest))
            if len(release)!=1:continue
            rc,free=release[0]
            if len(leads)>=MAX_LEADS:truncated=True;break
            leads.append({"kind":"paired_streaming_halves","allocation_call_va":call,"release_call_va":rc,
                          "allocator_va":alloc,"release_va":free,"flags":word(m.group(1)),
                          "size_multiplier":2,"second_half_layout_va":sec.vaddr+at,
                          "size_argument":0,"flags_argument":1,
                          "runtime_verified":False,"patch_eligible":False,
                          "reason":"Two buffer addresses depend on the full allocated extent; do not halve allocation in isolation."})
            for pattern,kind in ((HEADER,"initial_read_buffer"),(WORKSPACE,"dimension_dependent_workspace")):
                for h in pattern.finditer(raw):
                    if h.group(1)!=m.group(1):continue
                    hc=sec.vaddr+h.end()-(9 if pattern is HEADER else 7)
                    dest=target(hc,h.groups()[-1])
                    if unwrap(x,dest)!=unwrap(x,alloc) or not decoded_call(x,res,hc,dest):continue
                    if len(leads)>=MAX_LEADS:truncated=True;break
                    row={"kind":kind,"allocation_call_va":hc,"allocator_va":dest,
                         "size_argument":0,"flags_argument":1,"flags":word(h.group(1)),
                         "runtime_verified":False,"patch_eligible":False}
                    if pattern is HEADER:
                        row["nominal_requested_bytes"]=word(h.group(2))
                        # The successful open path reads header fields from
                        # ESI, passes ESI to the matching free wrapper, then
                        # computes the streaming extent. Do not infer error
                        # path cleanup or actual runtime free from this lead.
                        early=[]
                        for hm in HEADER_RELEASE.finditer(raw,h.end(),m.start()) if h.end()<m.start() else ():
                            hc2=sec.vaddr+hm.end()-5
                            hd=target(hc2,hm.group(2))
                            if hm.group(1)==h.group(1) and unwrap(x,hd)==unwrap(x,free) and decoded_call(x,res,hc2,hd):
                                early.append(hc2)
                        if len(early)==1:
                            row["early_release_call_va"]=early[0]
                            row["release_before_streaming_static_lead"]=True
                    if row not in leads:leads.append(row)
    return {"decoder_sections":sections,"allocation_leads":leads,"truncated":truncated,
            "reclaimed_bytes_verified":False,"patch_eligible":False,
            "note":"Observe actual requests, returns and release lifetimes across FMV phases before attempting any decoder changes."}

def trace_requests(trace,sites):
    """Extract only typed first observations, never total live allocation.
    sites must be the local exact diagnostic manifest, not inferred from EAX.
    """
    if not isinstance(sites,(list,tuple)) or not 1<=len(sites)<=19:raise ValueError("Invalid local site descriptors")
    entries={};rows=[];live={};ambiguous=set()
    for e in trace["events"]:
        i=e["site"]
        if not 0<=i<len(sites):continue
        s=sites[i];kind=s.get("kind")
        if kind not in ("allocation","release"):continue
        if e["phase"]=="entry":
            entries[i]=e
            continue
        if i not in entries:continue
        prev=entries[i]
        if e.get("stack_words")!=prev.get("stack_words") or e.get("entered")!=prev.get("entered"):continue
        args=prev.get("stack_words",[])
        index=s.get("argument")
        if type(index)!=int or not 0<=index<len(args):continue
        value=args[index]
        if type(value)!=int or not 0<=value<=0xffffffff:continue
        row={"site":i,"label":s.get("label",""),"kind":kind,"sequence":e["sequence"]}
        if kind=="allocation":
            if s.get("return_type")!="pointer":continue
            ptr=e.get("eax")
            if type(ptr)!=int or not 0<=ptr<=0xffffffff:continue
            row.update(requested_bytes=value,returned_nonnull=bool(ptr))
            flags_index=s.get("flags_argument")
            flags=args[flags_index] if type(flags_index)==int and 0<=flags_index<len(args) else None
            if ptr and type(flags)==int:
                if ptr in live:ambiguous.add(ptr)
                else:live[ptr]=(i,value,flags)
        else:
            row["release_call_returned"]=True
            flags_index=s.get("flags_argument")
            flags=args[flags_index] if type(flags_index)==int and 0<=flags_index<len(args) else None
            prior=live.get(value)
            if prior and value not in ambiguous and type(flags)==int and prior[2]==flags:
                row.update(matched_first_allocation_site=prior[0],matched_requested_bytes=prior[1])
                del live[value]
        rows.append(row)
    # Sum *requests*, not simultaneously live bytes. An early header free
    # may be absent from the selected sites and the same pointer may recur.
    allocations=[v for v in rows if v["kind"]=="allocation"]
    releases=[v for v in rows if "matched_first_allocation_site" in v]
    return {"observations":rows,"allocation_request_count":len(allocations),
            "first_requested_bytes_sum":sum(v["requested_bytes"] for v in allocations),
            "first_nonnull_requested_bytes_sum":sum(v["requested_bytes"] for v in allocations if v["returned_nonnull"]),
            "first_matched_release_requested_bytes_sum":sum(v["matched_requested_bytes"] for v in releases),
            "matched_first_release_count":sum("matched_first_allocation_site" in v for v in rows),
            "physical_bytes_verified":False,"lifetime_complete":False,
            "note":"First persisted call-site observations only. Not a live-byte sum; allocator overhead, reuse and later calls are unknown."}

def coarse_headroom(fmv_mib,gameplay_mib):
    """User display readings, not exact bytes or a guarantee of safety."""
    if any(type(v)!=int or not 0<=v<=256 for v in (fmv_mib,gameplay_mib)):raise ValueError("Invalid whole-MiB readings")
    return {"fmv_display_mib":fmv_mib,"gameplay_display_mib":gameplay_mib,
            "display_difference_mib":gameplay_mib-fmv_mib,"precision":"whole MiB; rounding method unknown",
            "status":"critical_fmv_headroom" if fmv_mib==0 else "low_fmv_headroom" if fmv_mib<2 else "observed_headroom",
            "qualified":False,"note":"A zero reading may mean less than one MiB, not literally zero bytes. Do not treat as full qualification or reduce an unrelated heap."}
