"""Automated bounded allocation/release tracking on exact local pairs.

This measures selected completion events and requested bytes, not all game
allocations or physical free pages. No unproven free or allocation edit.
"""
from . import allocation_lifetime as L,memory_ledger as M
from .allocation_probe import ORDINAL_ARGS
from .runtime_graphics import _rel32,checked_session
from .engine_experiments import storage_check
from .workspace_reuse import reservation,subregion,fits
from .patch import Recipe,PatchError
from .xbdm_reader import DebugError
import struct

MAX_PAIRS=4
FAMILY_CAPACITY=64
MAX_FAMILY_HOOKS=24
def at(x,res,va,ordinal):
    raw=x.read_va(va,6)
    if not raw or len(raw)<5:raise PatchError("Missing kernel call")
    if len(raw)==6 and raw[:2]==b"\xff\x15":
        old=raw;slot=struct.unpack_from("<I",raw,2)[0]
    elif raw[:1]==b"\xe8":
        old=raw[:5];target=va+5+struct.unpack_from("<i",old,1)[0]
        stub=x.read_va(target,6);sec=x.section_of_va(target)
        if not stub or len(stub)!=6 or stub[:2]!=b"\xff\x25" or not sec or not sec.executable or not sec.flags&2 or target+6>sec.vaddr+min(sec.raw_size,sec.vsize):raise PatchError("Unverified kernel JMP stub")
        slot=struct.unpack_from("<I",stub,2)[0]
    else:raise PatchError("Unsupported kernel call encoding")
    if x.kernel_imports.get(slot)!=ordinal:raise PatchError("Unexpected kernel call")
    if not any(v[0]==va and v[1]==len(old) and v[2]=="call" for v in res.disasm_function(va)):raise PatchError("Undecoded kernel call")
    sec=x.section_of_va(va);data=x.section_of_va(slot)
    if not sec or not sec.executable or not sec.flags&2 or va+len(old)>sec.vaddr+min(sec.raw_size,sec.vsize) or not data or not data.flags&2 or x.read_va(slot,4) is None:raise PatchError("Nonpreloaded kernel call")
    if any(va+i in res.xrefs or va+i in res.branch_destinations for i in range(1,len(old))):raise PatchError("Referenced call interior")
    return old,slot

def specs(x,res):
    _,pairs,cut=L.inventory(x,res)
    if cut:return []
    chosen=[]
    for p in sorted(pairs,key=lambda p:(p.ordinal not in (165,166),p.allocation,p.release)):
        if p.ordinal not in ORDINAL_ARGS:continue
        try:at(x,res,p.allocation,p.ordinal);at(x,res,p.release,L.ALLOC[p.ordinal])
        except PatchError:continue
        if any(p.allocation==v["allocation_call_va"] or p.release==v["release_call_va"] for v in chosen):continue
        chosen.append({"allocation_call_va":p.allocation,"release_call_va":p.release,"ordinal":p.ordinal})
        if len(chosen)>=MAX_PAIRS:break
    # Also recognize one-to-one ownership anchors across functions. This
    # is still observational; pointer collisions/unknown releases fault the
    # scoped ledger rather than authorizing a free.
    if len(chosen)<MAX_PAIRS:
        from .heap_inventory import scan
        anchors,_,truncated=scan(x,res)
        if not truncated:
            for anchor in anchors:
                if anchor.ambiguous or not anchor.matched_release or len(anchor.allocation_sites)!=1 or len(anchor.release_sites)!=1:continue
                alloc,free=anchor.allocation_sites[0],anchor.release_sites[0]
                if any(alloc==v["allocation_call_va"] or free==v["release_call_va"] for v in chosen):continue
                raw=x.read_va(alloc,6)
                if not raw or len(raw)!=6 or raw[:2]!=b"\xff\x15":continue
                n=x.kernel_imports.get(struct.unpack_from("<I",raw,2)[0])
                if n not in ORDINAL_ARGS:continue
                try:at(x,res,alloc,n);at(x,res,free,L.ALLOC[n])
                except PatchError:continue
                chosen.append({"allocation_call_va":alloc,"release_call_va":free,"ordinal":n})
                if len(chosen)>=MAX_PAIRS:break
    return chosen or family_specs(x,res)

def family_specs(x,res):
    """Observe whole discovered allocator families when no static pair exists.
    Track returned addresses privately at runtime, never guess a release pair.
    A missing/unknown release or bounded table overflow invalidates the ledger.
    """
    calls={}
    for f in getattr(res,"funcs",{}).values():
        for va,n,_ in getattr(f,"kernel_calls",()):
            if n in L.ALLOC or n in (17,171):
                calls.setdefault(va,set()).add(n)
    chosen=[]
    for free,ords in ((171,(165,166)),(17,(14,15))):
        relevant=[(va,ns) for va,ns in sorted(calls.items()) if ns.intersection((*ords,free))]
        if not relevant or len(relevant)>MAX_FAMILY_HOOKS or any(len(ns)!=1 for _,ns in relevant):continue
        alloc=[];release=[]
        try:
            for va,ns in relevant:
                n=next(iter(ns));at(x,res,va,n)
                if n==free:release.append(va)
                else:alloc.append([va,n])
        except PatchError:continue
        if alloc and release:
            chosen.append({"allocation_call_va":alloc[0][0],"release_call_va":release[0],"ordinal":alloc[0][1],
                           "allocation_calls":alloc,"release_calls":release,"release_ordinal":free,
                           "scope_kind":"discovered_family","capacity":FAMILY_CAPACITY})
    return chosen

def capacity(row):return row.get("capacity",M.CAPACITY)
def row_size(row):return M.HEADER_BYTES+capacity(row)*16
def size(rows):return sum(row_size(row) for row in rows)
def hook_specs(row):
    if row.get("scope_kind")=="discovered_family":
        return [(1,va,n,ORDINAL_ARGS[n]) for va,n in row["allocation_calls"]]+[(2,va,row["release_ordinal"],1) for va in row["release_calls"]]
    n=row["ordinal"]
    return [(1,row["allocation_call_va"],n,ORDINAL_ARGS[n]),(2,row["release_call_va"],L.ALLOC[n],1)]
def session(x,res,cave,state,rows,*,sub=False):
    p=reservation(x)
    if not p or (not subregion(p,cave,state) if sub else (cave,state)!=(p[0].vaddr,p[1].vaddr)) or x.sha256()!=res.xbe.sha256():raise PatchError("Ledger workspace differs")
    if not rows or rows!=specs(x,res):raise PatchError("Ledger pairs differ")
    code=bytearray();hooks=[];recipes=[]
    storage=state
    for i,row in enumerate(rows):
        for j,(kind,va,ordinal,argc) in enumerate(hook_specs(row)):
            old,slot=at(x,res,va,ordinal)
            entry=cave+len(code);code.extend(M.wrapper(slot,storage,argc,kind,capacity=capacity(row)))
            raw=b"\xe8"+_rel32(va,entry)+(b"\x90" if len(old)==6 else b"");hooks.append((va,raw))
            key=f"native-ledger-{i}-{kind}" if row.get("scope_kind")!="discovered_family" else f"native-ledger-{i}-{kind}-{j}"
            recipes.append(Recipe(key,"Observe allocator/release lifetime",va,old,raw,category="diagnostics",depends_on=["native-ledger-code"]))
        storage+=row_size(row)
    if not fits(p,cave,state,len(code),size(rows)) or size(rows)>p[1].raw_size:raise PatchError("Ledger exceeds workspace")
    pad=storage_check(x,res,cave,len(code),exec=True)
    storage_check(x,res,state,size(rows),write=True)
    recipes.insert(0,Recipe("native-ledger-code","Scoped allocation lifetime ledgers",cave,pad,bytes(code),category="diagnostics"))
    return checked_session(x,recipes),bytes(code),hooks

def sample(read,state,rows):
    # Read aggregate headers only, never the underlying pointer tables.
    result=[]
    va=state
    for row in rows:
        current=va;va+=row_size(row)
        try:
            raw=read(current,M.HEADER_BYTES)
            if raw!=read(current,M.HEADER_BYTES):continue
            v=M.summarize(raw,capacity=capacity(row))
        except DebugError:continue
        if v["events"] or v["fault_flags"]:result.append({**row,**v})
    return {"allocation_lifetime_ledgers":result,"observed_site_count":len(result),
            "fault_flags":int(any(v["fault_flags"] for v in result)),
            "scope":"Selected pairs or discovered allocator families; requested byte peaks and release matches, no complete heap or physical savings claim"}
