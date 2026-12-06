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
def at(x,res,va,ordinal):
    old=x.read_va(va,6)
    if not old or len(old)!=6 or old[:2]!=b"\xff\x15":raise PatchError("Expected exact indirect kernel call")
    slot=struct.unpack_from("<I",old,2)[0]
    if x.kernel_imports.get(slot)!=ordinal:raise PatchError("Unexpected kernel call")
    if not any(L.exact_call(x,v,ordinal) for v in res.disasm_function(va) if v[0]==va):raise PatchError("Undecoded kernel call")
    sec=x.section_of_va(va);data=x.section_of_va(slot)
    if not sec or not sec.executable or not sec.flags&2 or va+6>sec.vaddr+min(sec.raw_size,sec.vsize) or not data or not data.flags&2:raise PatchError("Nonpreloaded kernel call")
    if any(va+i in res.xrefs or va+i in res.branch_destinations for i in range(1,6)):raise PatchError("Referenced call interior")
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
    return chosen

def size(rows):return M.SAMPLE_BYTES*len(rows)
def session(x,res,cave,state,rows,*,sub=False):
    p=reservation(x)
    if not p or (not subregion(p,cave,state) if sub else (cave,state)!=(p[0].vaddr,p[1].vaddr)) or x.sha256()!=res.xbe.sha256():raise PatchError("Ledger workspace differs")
    if not rows or rows!=specs(x,res):raise PatchError("Ledger pairs differ")
    code=bytearray();hooks=[];recipes=[]
    for i,row in enumerate(rows):
        n=row["ordinal"];storage=state+i*M.SAMPLE_BYTES
        for kind,va,ordinal,argc in ((1,row["allocation_call_va"],n,ORDINAL_ARGS[n]),(2,row["release_call_va"],L.ALLOC[n],1)):
            old,slot=at(x,res,va,ordinal)
            entry=cave+len(code);code.extend(M.wrapper(slot,storage,argc,kind))
            raw=b"\xe8"+_rel32(va,entry)+b"\x90";hooks.append((va,raw))
            recipes.append(Recipe(f"native-ledger-{i}-{kind}","Observe matched allocator/release",va,old,raw,category="diagnostics",depends_on=["native-ledger-code"]))
    if not fits(p,cave,state,len(code),size(rows)) or size(rows)>p[1].raw_size:raise PatchError("Ledger exceeds workspace")
    pad=storage_check(x,res,cave,len(code),exec=True)
    storage_check(x,res,state,size(rows),write=True)
    recipes.insert(0,Recipe("native-ledger-code","Scoped allocation lifetime ledgers",cave,pad,bytes(code),category="diagnostics"))
    return checked_session(x,recipes),bytes(code),hooks

def sample(read,state,rows):
    # Read aggregate headers only, never the underlying pointer tables.
    result=[]
    for i,row in enumerate(rows):
        va=state+i*M.SAMPLE_BYTES
        try:
            raw=read(va,M.HEADER_BYTES)
            if raw!=read(va,M.HEADER_BYTES):continue
            v=M.summarize(raw)
        except DebugError:continue
        if v["events"] or v["fault_flags"]:result.append({**row,**v})
    return {"allocation_lifetime_ledgers":result,"observed_site_count":len(result),
            "fault_flags":int(any(v["fault_flags"] for v in result)),
            "scope":"Exact paired calls only; requested byte peaks and release matches, no complete heap or physical savings claim"}
