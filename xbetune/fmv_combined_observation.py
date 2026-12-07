"""Two passive FMV probes in one isolated original-mode executable.

Same capture does not imply same object, frame or allocation generation.
No arbitrary resource dereference, additional game calls or format change.
"""
import json,shutil
from pathlib import Path
from .patch import PatchError,Recipe
from .runtime_graphics import _rel32,checked_session
from .engine_experiments import direct_target,stack_abi,storage_check
from .engine_discovery import PlacementIndex
from . import surface_runtime_probe as S,fmv_copy_observation as C
from . import fmv_selector,fmv_copy_flow,fmv_resource_link

MODE="fmv_combined_observation"
CREATE="fmv_texture_result"
SIZE=S.RESULT_SIZE+C.SIZE
KEYS=("copy_call","creation_target","copy_target")
FORMATS={0x1e:(3,4),0x11:(10,2)}

def linked_calls(x,res,*,stopped=lambda:False):
    if res.xbe.sha256()!=x.sha256():raise PatchError("FMV analysis identity differs")
    a=fmv_selector.inspect(x,res,stopped=stopped)
    b=fmv_copy_flow.inspect(x,res,stopped=stopped)
    c=fmv_resource_link.inspect(x,res,a,b,stopped=stopped)
    rows=c.get("links",[])
    if stopped() or any(v.get("truncated") for v in (a,b,c)) or len(rows)!=1:
        raise PatchError("Requires one non-truncated FMV resource linkage")
    row=rows[0]
    if row.get("multiple_indexed_creation_leads") or row.get("multiple_indexed_accessor_leads"):
        raise PatchError("Ambiguous FMV resource linkage")
    create,copy=row["creation_call_va"],row["copy_call_va"]
    if sum(v["copy_call_va"]==copy for v in b["leads"])!=1:
        raise PatchError("FMV copy site differs from local inventory")
    old,ct=direct_target(x,res,create);other,bt=direct_target(x,res,copy)
    stack_abi(res,ct,28)
    if S.probe_symbol(res,ct)!=S.KINDS[CREATE] or not C.check_target(res,bt):
        raise PatchError("Unsupported FMV call ABI")
    if any(lo<r<lo+5 for lo in (create,copy) for r in set(res.xrefs)|set(res.branch_destinations)):
        raise PatchError("Referenced FMV hook interior")
    if len({create,copy,ct,bt})!=4:
        raise PatchError("Ambiguous FMV call and target identities")
    return create,copy,ct,bt

def payload(cave,state,ct,bt):
    a=S.blob(cave,ct,state,CREATE)
    b=C.blob(cave+len(a),bt,state+S.RESULT_SIZE)
    return a,b

def spans(d,code_bytes):
    return ((d["call"],5,True),(d["copy_call"],5,True),
        (d["cave"],code_bytes,True),(d["storage"],SIZE,False),
        (d["creation_target"],1,True),(d["copy_target"],1,True))

def check_spans(x,d,code_bytes):
    for i,(va,n,execute) in enumerate(spans(d,code_bytes)):
        sec=x.section_of_va(va)
        if (not sec or not sec.flags&2 or sec.executable!=execute
            or (not execute and not sec.writable)
            or va+n>sec.vaddr+min(sec.vsize,sec.raw_size)
            or any(va<b+m and b<va+n for b,m,_ in spans(d,code_bytes)[:i])):
            raise PatchError("FMV diagnostic spans overlap or are not preloaded")

def select(x,res,*,stopped=lambda:False):
    create,copy,ct,bt=linked_calls(x,res,stopped=stopped)
    a,b=payload(create,create,ct,bt)
    n=len(a+b)
    avoid=[(create,create+5),(copy,copy+5),(ct,ct+1),(bt,bt+1)]
    idx=PlacementIndex(res)
    for cave in idx.find(n,executable=True,exclude=avoid,limit=12):
        for state in idx.find(SIZE,writable=True,exclude=avoid+[(cave,cave+n)],limit=12):
            if stopped():raise PatchError("FMV diagnostic cancelled")
            d=dict(call=create,copy_call=copy,creation_target=ct,copy_target=bt,cave=cave,storage=state)
            if state%4:continue
            a,b=payload(cave,state,ct,bt)
            try:
                check_spans(x,d,len(a+b))
                pad=storage_check(x,res,cave,len(a+b),exec=True)
                storage_check(x,res,state,SIZE,write=True)
            except PatchError:continue
            key="fmv-combined"
            recs=[Recipe(key+"-code","Passive paired movie observation",cave,pad,a+b,category=key),
                Recipe(key+"-creation","Observe original texture creation",create,x.read_va(create,5),
                    b"\xe8"+_rel32(create,cave),category=key,depends_on=[key+"-code"]),
                Recipe(key+"-copy","Observe original decoder arguments",copy,x.read_va(copy,5),
                    b"\xe8"+_rel32(copy,cave+len(a)),category=key,depends_on=[key+"-code"])]
            return recs,d
    raise PatchError("No disjoint preloaded FMV diagnostic workspace")

def validate(x,d):
    names=("call","cave","storage",*KEYS)
    if any(type(d.get(k))!=int or not 0x10000<=d[k]<0x80000000 for k in names) or d["storage"]%4:
        raise PatchError("Invalid paired FMV descriptor")
    a,b=payload(d["cave"],d["storage"],d["creation_target"],d["copy_target"])
    check_spans(x,d,len(a+b))
    hook=b"\xe8"+_rel32(d["call"],d["cave"])
    other=b"\xe8"+_rel32(d["copy_call"],d["cave"]+len(a))
    if (x.read_va(d["call"],5)!=hook or x.read_va(d["copy_call"],5)!=other
        or x.read_va(d["cave"],len(a+b))!=a+b or x.read_va(d["storage"],SIZE)!=bytes(SIZE)):
        raise PatchError("Paired FMV payload differs")
    return hook,a+b,other

def review(creation,copy):
    """Recompute a conservative comparison; never claim actual buffer capacity."""
    dims=creation["last_successful_request_dimensions"]
    fmt=creation["last_successful_request_format"]
    status="insufficient_observations"
    nominal=None
    if creation["coverage_incomplete"] or copy["coverage_incomplete"]:
        status="coverage_fault"
    elif creation["failed_hresult_returns"]:
        status="texture_request_failure_observed"
    elif creation["successful_hresult_returns"] and copy["observed_requests"] and dims and fmt in FORMATS:
        expected,bpp=FORMATS[fmt]
        # Multiple successful requests may be different configurations;
        # the latest creation need not belong to the latest copy.
        if creation["successful_hresult_returns"]!=1 or copy["argument_changes"]:
            status="configuration_or_generation_ambiguous"
        elif copy["last_conversion_flags"]!=expected:
            status="possible_conversion_mismatch"
        elif (not copy["last_destination_nonnull"] or copy["last_pitch_bytes"]<dims[0]*bpp
              or copy["last_destination_height"]!=dims[1]):
            status="possible_destination_layout_mismatch"
        else:
            status="locally_compatible_arguments"
            nominal=dims[0]*dims[1]*bpp
    return {"status":status,"nominal_unpadded_request_bytes":nominal,
        "runtime_resource_identity_verified":False,"lock_success_verified":False,
        "copy_completed_verified":False,"physical_memory_verified":False,
        "patch_eligible":False}

def summarize(raw):
    if len(raw)!=SIZE:raise PatchError("Incomplete paired FMV sample")
    a=S.summarize(raw[:S.RESULT_SIZE],CREATE)
    b=C.summarize(raw[S.RESULT_SIZE:])
    return {"mode":MODE,"creation":a,"copy":b,"review":review(a,b)}

def capture(read,state):
    raw=read(state,SIZE)
    if raw!=read(state,SIZE):raise PatchError("Paired FMV sample changed during capture")
    return summarize(raw)

def clean(v):
    if not isinstance(v,dict) or v.get("mode")!=MODE:return None
    a,b=v.get("creation"),v.get("copy")
    if not isinstance(a,dict) or not isinstance(b,dict):return None
    if a.get("surface_kind")!=CREATE or b.get("surface_kind")!=C.KIND:return None
    a=S.clean({**a,"mode":"surface_observation"})
    b=S.clean({**b,"mode":"surface_observation"})
    if a is None or b is None:return None
    a.pop("mode");b.pop("mode")
    # Never preserve arbitrary report fields or a caller-supplied verdict.
    return {"mode":MODE,"creation":a,"copy":b,"review":review(a,b)}

def prepare(path,out,*,reviewed=False,stopped=lambda:False):
    from .analysis import Analyzer
    from .xbe import Xbe
    from .stage_probe import descriptor
    if reviewed is not True:raise PatchError("Explicit passive FMV diagnostic review required")
    src=Path(path);out=Path(out)
    if not src.is_file() or src.stat().st_size>256*1024*1024 or out.exists():
        raise PatchError("Choose an isolated new output directory")
    x=Xbe.load(str(src));res=Analyzer(x,learn=False,cancel=stopped).run()
    recs,d=select(x,res,stopped=stopped)
    trial=checked_session(x,recs)
    if stopped() or Xbe.load(str(src)).sha256()!=x.sha256():raise PatchError("Cancelled or source changed")
    out.mkdir()
    try:
        exe=out/src.name;exe.write_bytes(trial.xbe.data)
        meta=descriptor(x,trial.xbe,exe.name,d["call"],d["cave"],d["storage"],MODE,pair_info=d)
        (out/(exe.name+".xbetune-probe.json")).write_text(json.dumps(meta,indent=2),encoding="utf-8")
        (out/(exe.name+".xbetune-patch.json")).write_text(json.dumps(trial.journal(),indent=2),encoding="utf-8")
        if Xbe.load(str(exe)).sha256()!=meta["patched_sha256"]:raise PatchError("Candidate readback differs")
    except Exception:
        shutil.rmtree(out);raise
    return meta
