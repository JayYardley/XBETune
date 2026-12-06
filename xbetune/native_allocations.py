"""Observe existing allocator calls without adding kernel imports or drawing.

One independent counter block per exact pool/contiguous allocation call.
No argument changes, no release/ownership claims, no live pointer export.
"""
import struct
from .allocation_probe import import_at,blob,SAMPLE_BYTES
from .allocation_inventory import inventory
from .runtime_graphics import _rel32,checked_session
from .patch import Recipe,PatchError
from .workspace_reuse import reservation

MAX_SITES=24

def candidates(x,res):
    leads,_=inventory(x,res)
    # Hardware-facing contiguous allocations first.
    leads=sorted(leads,key=lambda v:(v.ordinal not in (165,166),v.call))
    sites=[]
    for lead in leads:
        try:import_at(x,res,lead.call)
        except PatchError:continue
        if lead.call not in sites:sites.append(lead.call)
        if len(sites)>=MAX_SITES:break
    return sites

def session(parent,res,cave,state,calls):
    pair=reservation(parent)
    if not pair or (cave,state)!=(pair[0].vaddr,pair[1].vaddr):raise PatchError("Allocation probe needs dedicated storage")
    if res.xbe.sha256()!=parent.sha256():raise PatchError("Allocation analysis identity differs")
    if not isinstance(calls,list) or not 1<=len(calls)<=MAX_SITES or any(type(v)!=int for v in calls) or len(set(calls))!=len(calls):raise PatchError("Invalid allocation call list")
    if len(calls)*SAMPLE_BYTES>pair[1].raw_size:raise PatchError("Allocation records exceed reservation")
    code=bytearray();hooks=[];rows=[]
    for i,call in enumerate(calls):
        old,slot,ordinal=import_at(parent,res,call)
        sec=parent.section_of_va(call)
        if not sec or not sec.flags&2 or sec in pair or call+6>sec.vaddr+min(sec.vsize,sec.raw_size):raise PatchError("Allocation call not in original preloaded code")
        if any(call<v<call+6 for v in getattr(res,"xrefs",{})):raise PatchError("Interior allocation call reference")
        code.extend(bytes((-len(code))%16))
        address=cave+len(code)
        code.extend(blob(address,slot,state+i*SAMPLE_BYTES,ordinal))
        hooks.append((call,b"\xe8"+_rel32(call,address)+b"\x90"))
        rows.append(Recipe(f"native-allocation-hook-{i}","Observe existing allocator call",call,old,hooks[-1][1],category="diagnostics"))
    if len(code)>pair[0].raw_size or parent.read_va(cave,len(code))!=bytes(len(code)) or parent.read_va(state,len(calls)*SAMPLE_BYTES)!=bytes(len(calls)*SAMPLE_BYTES):raise PatchError("Allocation probe reservation unavailable")
    rows.insert(0,Recipe("native-allocation-code","Independent allocation counters",cave,bytes(len(code)),bytes(code),category="diagnostics"))
    return checked_session(parent,rows),bytes(code),hooks

def decode(parent,calls,first,second):
    if len(first)!=len(second) or len(first)!=len(calls)*SAMPLE_BYTES:raise PatchError("Invalid allocation record size")
    rows=[]
    for i,call in enumerate(calls):
        slot=struct.unpack_from("<I",parent.read_va(call,6),2)[0]
        a=first[i*SAMPLE_BYTES:(i+1)*SAMPLE_BYTES];b=second[i*SAMPLE_BYTES:(i+1)*SAMPLE_BYTES]
        entries,size,returns,failures=struct.unpack("<4I",b)
        stable=a==b and failures<=returns<=entries
        rows.append({"call_va":call,"ordinal":parent.kernel_imports[slot],"stable_sample":stable,
                     "entries":entries if stable else None,"last_request_bytes":size if stable and entries else None,
                     "returns":returns if stable else None,"null_returns":failures if stable else None})
    return {"allocation_sites":rows,"observed_site_count":sum(v["stable_sample"] and bool(v["entries"]) for v in rows),
            "scope":"independent counters; no allocation lifetime, peak memory or reclaimable RAM established"}
