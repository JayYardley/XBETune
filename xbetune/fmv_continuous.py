"""Bounded rolling FMV observations with a separate lifecycle prefix.

Ring history is lossy by design. The lifecycle prefix contains only
selected create/view/release returns; no claim of complete lifetime.
No dynamic pointer dereference; pointer values remain local.
"""
import struct
from . import fmv_resource_trace as F
from . import fmv_lifetime_audit as A
from .engine_experiments import direct_target,stack_abi,storage_check
from .runtime_graphics import _rel32,checked_session
from .patch import PatchError,Recipe
from .surface_provenance import slot
from .workspace_reuse import fits
from .native_runtime_probe import workspace

MODE="fmv_continuous_observation"
SIZE=F.SIZE+F.CAPACITY*F.ROW
MAX_RELEASES=4
KEYS=("creations","creation_failures","views","releases","zero_release_returns",
      "matched_texture_zero_returns","matched_surface_zero_returns","unmatched_zero_returns",
      "observed_texture_generations","ambiguous_lifecycle_events")

def discover(x,res,*,stopped=lambda:False):
    base,link=F.discover(x,res,stopped=stopped,with_link=True)
    audit=A.inspect(x,res,{"links":[link]},stopped=stopped)
    if stopped() or audit.get("truncated") or audit.get("status")!="literal_audit":
        raise PatchError("Incomplete FMV release reference audit")
    release=[]
    for row in audit["slots"]:
        address=row["slot_va"]
        for ref in row["reference_leads"]:
            if ref["kind"]!="release_call_lead":continue
            va=ref["instruction_va"];f=res.func_at(va)
            if not f:raise PatchError("FMV release caller unavailable")
            ins=res.disasm_function(f.va)
            i=next((i for i,v in enumerate(ins) if v[0]==va),-1)
            if i<0 or i+1>=len(ins):raise PatchError("FMV release instruction unavailable")
            v,w=ins[i:i+2]
            call=w[0]
            if v[2]!="push" or slot(x,v[3])!=address or va+v[1]!=call:
                raise PatchError("FMV release operand differs")
            _,target=direct_target(x,res,call)
            if not A._direct(x,res,w,"D3DResource_Release",("pThis",)):
                raise PatchError("FMV release ABI differs")
            stack_abi(res,target,4)
            if any(call+j in res.xrefs or call+j in res.branch_destinations for j in range(1,5)):
                raise PatchError("FMV release hook interior referenced")
            release.append([call,target])
    release=sorted({tuple(v) for v in release})
    if not 1<=len(release)<=MAX_RELEASES:raise PatchError("Requires bounded selected FMV release sites")
    if len({v[0] for v in release})!=len(release):raise PatchError("Ambiguous release call")
    return {**base,"release_sites":[list(v) for v in release]}

def calls(spec):
    return [spec[k] for k in ("call","view_call","lock_call","copy_call")]+[v[0] for v in spec["release_sites"]]

def payload(spec,cave,state):
    pairs=[(spec[a],spec[b]) for a,b in zip(("call","view_call","lock_call","copy_call"),
         ("creation_target","view_target","lock_target","copy_target"))]+[tuple(v) for v in spec["release_sites"]]
    code=bytearray();hooks=[]
    for i,(call,target) in enumerate(pairs):
        va=cave+len(code)
        code.extend(F.blob(va,target,state,min(i+1,5),spec["texture_slot"],rolling=True))
        hooks.append((call,b"\xe8"+_rel32(call,va)))
    return bytes(code),hooks

def session(x,res,cave,state,spec):
    pair=workspace(x,res,cave,state,sub=True)
    if spec!=discover(x,res):raise PatchError("Continuous FMV discovery differs")
    code,hooks=payload(spec,cave,state)
    if not fits(pair,cave,state,len(code),SIZE):raise PatchError("Continuous FMV workspace exhausted")
    d={**spec,"cave":cave,"storage":state}
    F.check_spans(x,d,len(code))
    # Extended data span and every release site must be disjoint, including
    # original target entries. Shared release target across calls is allowed.
    spans=[(v,5,True) for v,_ in hooks]
    targets={spec[k] for k in ("creation_target","view_target","lock_target","copy_target")}
    targets.update(v[1] for v in spec["release_sites"])
    spans += [(v,1,True) for v in sorted(targets)]
    spans += [(cave,len(code),True),(state,SIZE,False),(spec["texture_slot"],4,False)]
    for i,(va,n,execute) in enumerate(spans):
        sec=x.section_of_va(va)
        if (not sec or not sec.flags&2 or sec.executable!=execute or (not execute and not sec.writable)
            or va+n>sec.vaddr+min(sec.raw_size,sec.vsize) or any(va<b+m and b<va+n for b,m,_ in spans[:i])):
            raise PatchError("Continuous FMV span conflict")
    pad=storage_check(x,res,cave,len(code),exec=True)
    storage_check(x,res,state,SIZE,write=True)
    key="fmv-continuous"
    recipes=[Recipe(key+"-code","Observe selected movie lifecycle",cave,pad,code,category="diagnostics")]
    recipes.extend(Recipe(f"{key}-{i}","Observe original FMV call",va,x.read_va(va,5),h,
        category="diagnostics",depends_on=[key+"-code"]) for i,(va,h) in enumerate(hooks))
    return checked_session(x,recipes),code,hooks

def _rows(raw,off,n):
    return [struct.unpack_from("<8I",raw,off+i*F.ROW) for i in range(n)]

def summarize(raw):
    if len(raw)!=SIZE:raise PatchError("Invalid continuous FMV sample length")
    active,fault,total,life=struct.unpack_from("<4I",raw)
    if active or fault not in (0,1) or life>total:raise PatchError("Busy or invalid continuous FMV sample")
    recent=min(total,F.CAPACITY);saved=min(life,F.CAPACITY)
    ring=_rows(raw,F.HEADER,recent)
    if total>F.CAPACITY:
        i=total%F.CAPACITY;ring=ring[i:]+ring[:i]
    prefix=_rows(raw,F.SIZE,saved)
    if any(r[0] not in (1,2,3,4,5) or r[-1]!=i for i,r in enumerate(ring,total-recent+1)):
        raise PatchError("FMV rolling sequence differs")
    seq=[r[-1] for r in prefix]
    if any(r[0] not in (1,2,5) for r in prefix) or seq!=sorted(set(seq)) or any(not 1<=s<=total for s in seq):
        raise PatchError("FMV lifecycle sequence differs")
    # Retained copies of the same sequence must be byte-identical.
    by={r[-1]:r for r in prefix}
    if any(r[-1] in by and by[r[-1]]!=r for r in ring):
        raise PatchError("FMV overlapping rows differ")
    if life<=F.CAPACITY and any(r[0] in (1,2,5) and r[-1] not in by for r in ring):
        raise PatchError("Missing selected lifecycle record")
    c={k:0 for k in KEYS}
    tex=surf=None
    for kind,a,b,w,fmt,hr,old,_ in prefix:
        if kind==1:
            if hr&0x80000000:
                c["creation_failures"]+=1
                if a:c["ambiguous_lifecycle_events"]+=1
                tex=surf=None
            else:
                c["creations"]+=1
                if a and a!=old and not old and tex is None and 1<=b<=4096 and 1<=w<=4096:
                    tex=a;surf=None;c["observed_texture_generations"]+=1
                else:c["ambiguous_lifecycle_events"]+=1;tex=surf=None
        elif kind==2:
            c["views"]+=1
            if fmt or hr or old or not tex or a!=tex or b or not w or w==a:
                c["ambiguous_lifecycle_events"]+=1;surf=None
            else:surf=w
        else:
            c["releases"]+=1
            if w or fmt or hr or old or not a:
                c["ambiguous_lifecycle_events"]+=1;tex=surf=None;continue
            if b:continue
            c["zero_release_returns"]+=1
            if a==surf:
                c["matched_surface_zero_returns"]+=1;surf=None
            elif a==tex:
                c["matched_texture_zero_returns"]+=1;tex=surf=None
            else:c["unmatched_zero_returns"]+=1;c["ambiguous_lifecycle_events"]+=1
    pairs=0
    if not fault and life<=F.CAPACITY and not c["ambiguous_lifecycle_events"]:
        # Reconstruct only from retained selected lifecycle records strictly
        # preceding each adjacent lock/copy pair, never from future events.
        for lock,copy in zip(ring,ring[1:]):
            if lock[0]!=3 or copy[0]!=4:continue
            before=[r for r in prefix if r[-1]<lock[-1]]
            tex=surf=None;dims=None
            for k,a,b,w,fmt,hr,old,_ in before:
                if k==1:
                    tex=a if not hr&0x80000000 else None;surf=None
                    dims=(b,w,fmt) if tex else None
                elif k==2:surf=w if a==tex and b==0 else None
                elif k==5 and not b:
                    if a==surf:surf=None
                    if a==tex:tex=surf=dims=None
            if (dims and dims[2]==0x1e and surf and lock[1]==surf and lock[2]
                and not (lock[3] or lock[4] or lock[5] or lock[6])
                and copy[1] and dims[0]*4<=copy[2]<2**31 and copy[3]==dims[1]
                and copy[4]==3 and not (copy[5] or copy[6])):
                pairs+=1
    return result(total,life,bool(fault),c,sum(r[0]==3 for r in ring),sum(r[0]==4 for r in ring),pairs)

def result(total,life,fault,c,locks,copies,pairs=0):
    return {"mode":MODE,"total_selected_events":total,"lifecycle_events":life,
        "recent_events":min(total,F.CAPACITY),"retained_lifecycle_events":min(life,F.CAPACITY),
        "rolling_events_overwritten":max(0,total-F.CAPACITY),
        "lifecycle_events_omitted":max(0,life-F.CAPACITY),
        "recent_lock_returns":locks,"recent_copy_entries":copies,"recent_compatible_32bit_pairs":pairs,"coverage_fault":fault,"counts":c,
        "runtime_resource_identity_verified":False,"complete_lifetime_verified":False,
        "lock_success_verified":False,"copy_completed_verified":False,
        "physical_memory_verified":False,"patch_eligible":False}

def clean(v):
    if not isinstance(v,dict) or v.get("mode")!=MODE:return None
    t,l,locks,copies=(v.get(k) for k in ("total_selected_events","lifecycle_events","recent_lock_returns","recent_copy_entries"))
    if any(type(a)!=int or not 0<=a<=0xffffffff for a in (t,l,locks,copies)) or l>t or locks+copies>min(t,F.CAPACITY):return None
    fault=v.get("coverage_fault");c=v.get("counts")
    if type(fault)!=bool or not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=min(l,F.CAPACITY) for k in KEYS):return None
    if sum(c[k] for k in KEYS[:4])!=min(l,F.CAPACITY) or c["zero_release_returns"]>c["releases"] or c["observed_texture_generations"]>c["creations"]:return None
    if sum(c[k] for k in KEYS[5:8])!=c["zero_release_returns"]:return None
    for k in ("runtime_resource_identity_verified","complete_lifetime_verified","lock_success_verified","copy_completed_verified","physical_memory_verified","patch_eligible"):
        if v.get(k) is not False:return None
    pairs=v.get("recent_compatible_32bit_pairs",0)
    if type(pairs)!=int or not 0<=pairs<=min(locks,copies) or pairs and (fault or l>F.CAPACITY or c["ambiguous_lifecycle_events"] or not c["observed_texture_generations"]):return None
    return result(t,l,fault,{k:c[k] for k in KEYS},locks,copies,pairs)
