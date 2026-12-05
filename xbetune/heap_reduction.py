"""Read-only, evidence-gated first arena reduction experiment planner.

A proposal is not a safe capacity, a patch recipe, or proven free physical RAM.
The operator must attest to one uninterrupted test run on the same console and
the exact instrumented title. Hashes bind the selected local files, not the
authenticity or completeness of a user's telemetry.
"""
import json
import math
from datetime import datetime
from pathlib import Path
from . import arena_multi, budget, reports
from .arena_capacity import MAX_CAPACITY
from .runtime_graphics import checked_session

MIB=1024*1024
PAGE=4096
STAGES=("startup_menu","gameplay","level_transition","cinematic_or_stress")
MAX_JSON=256*1024
TRIAL_DIVISORS=(1,2,4)

def reduction_steps(limit):
    """Distinct positive page-aligned trials, from full bounded trial to gentler."""
    if type(limit)!=int or limit<0:raise ValueError("Invalid reduction limit")
    return tuple(dict.fromkeys(n for d in TRIAL_DIVISORS if (n:=limit//d//PAGE*PAGE)>0))

def load_json(path):
    with open(path,"rb") as f:raw=f.read(MAX_JSON+1)
    if len(raw)>MAX_JSON:raise ValueError("Evidence file exceeds size limit")
    obj=json.loads(raw.decode("utf-8-sig"))
    if not isinstance(obj,dict):raise ValueError("Expected a JSON object")
    return obj

def source_identity(x,res,descriptor_path):
    """Recreate the diagnostic from the exact scanned source; refuse edits."""
    from .xbe import Xbe
    p=Path(descriptor_path)
    d=load_json(p)
    if d.get("schema")!="xbetune-stage-probe-v1" or d.get("mode")!="arena_multi" or d.get("source_sha256")!=x.sha256():
        raise ValueError("Select a multi-writer descriptor for the exact scanned source XBE")
    name=d.get("output_filename")
    if not isinstance(name,str) or not name or Path(name).name!=name or "/" in name or "\\" in name or ":" in name or name in (".",".."):
        raise ValueError("Invalid instrumented filename")
    for k in ("call","cave","storage"):
        if type(d.get(k))!=int or not 0x10000<=d[k]<0x80000000:raise ValueError("Invalid diagnostic addresses")
    call,cave,storage=(d[k] for k in ("call","cave","storage"))
    parent,analysis=x,res
    if "expanded_parent_sha256" in d:
        from . import probe_workspace
        parent,analysis,code_va,data_va=probe_workspace.load(x,res,p.parent,"arena")
        if parent.sha256()!=d["expanded_parent_sha256"] or (cave,storage)!=(code_va,data_va):raise ValueError("Expanded arena parent or placement differs")
    _,_,_,info=arena_multi.layout(parent,analysis,call,cave,storage)
    if any(d.get(k)!=v for k,v in info.items()):raise ValueError("Descriptor does not identify the source arena")
    # Require the exact generated binary, with no unrelated byte changes.
    generated=checked_session(parent,arena_multi.recipes(parent,analysis,call,cave,storage)).xbe
    actual=Xbe.load(str(p.with_name(name)))
    if generated.sha256()!=actual.sha256() or actual.sha256()!=d.get("patched_sha256"):
        raise ValueError("Instrumented executable differs from the reproducible diagnostic")
    return {"source_sha256":x.sha256(),"patched_sha256":actual.sha256(),
            "capacity_bytes":info["capacity"],"writer_count":len(info["writers"]),
            "first_writer":call}

def _utc(value):
    if not isinstance(value,str) or len(value)>64:raise ValueError("Missing capture time")
    t=datetime.fromisoformat(value.replace("Z","+00:00"))
    if t.tzinfo is None:raise ValueError("Capture time must include timezone")
    return t

def plan(identity,samples,*,attested=False,ram_mib=64,color_bpp=4,depth_bpp=4,msaa=1,back_buffers=1,trial_divisor=1):
    if attested is not True:raise ValueError("Confirm the same uninterrupted instrumented run and completed checkpoints")
    cap=identity.get("capacity_bytes");n=identity.get("writer_count")
    if not reports.hashval(identity.get("source_sha256")) or not reports.hashval(identity.get("patched_sha256")) or type(cap)!=int or not 0<cap<=MAX_CAPACITY or type(n)!=int or not 2<=n<=arena_multi.MAX_WRITERS:
        raise ValueError("Invalid diagnostic identity")
    if type(ram_mib)!=int or ram_mib not in (64,128,256) or cap>ram_mib*MIB:
        raise ValueError("Capacity exceeds selected console RAM")
    for value,options in ((color_bpp,(2,4)),(depth_bpp,(0,2,4)),(msaa,(1,2,4,9)),(back_buffers,(1,2,3))):
        if type(value)!=int or value not in options:raise ValueError("Invalid graphics budget assumption")
    if type(trial_divisor)!=int or trial_divisor not in TRIAL_DIVISORS:raise ValueError("Unsupported reduction trial")
    if not isinstance(samples,dict) or set(samples)!=set(STAGES):
        raise ValueError("Four distinct checkpoint captures are required")
    previous=None;previous_time=None;peak=0;growth=[]
    for stage in STAGES:
        sample=samples[stage]
        if not isinstance(sample,dict) or sample.get("schema")!="xbetune-stage-sample-v1" or sample.get("patched_sha256")!=identity["patched_sha256"]:
            raise ValueError(f"{stage}: sample must match exact diagnostic XBE")
        clean=reports.clean_arena_multi(sample)
        if clean is None or clean["fault_flags"] or clean["capacity_bytes"]!=cap or clean["writer_count"]!=n or clean["peak_observed_bytes"] is None:
            raise ValueError(f"{stage}: invalid, empty, or faulted arena measurement")
        t=_utc(sample.get("utc"))
        if previous is not None:
            if t<=previous_time or clean["observations"]<=previous["observations"] or clean["peak_observed_bytes"]<peak or any(a<b for a,b in zip(clean["writer_observations"],previous["writer_observations"])):
                raise ValueError(f"{stage}: expected chronological cumulative progress in one run")
            growth.append({"stage":stage,"peak_increase_bytes":clean["peak_observed_bytes"]-peak})
        previous=clean;previous_time=t;peak=clean["peak_observed_bytes"]
    if previous["observed_writers"]!=n:raise ValueError("At least one recognized writer was not exercised")
    # Round retained capacity upward and nominal reduction downward. Only
    # page-aligned backing allocations are considered at this stage.
    # A late cumulative high-water jump may indicate a substantially
    # different working set. Retain at least one further observed jump
    # in addition to the measured peak, not just a fixed percentage.
    largest_growth=max((v["peak_increase_bytes"] for v in growth),default=0)
    margin=max(2*MIB,(peak+3)//4,largest_growth)
    floor=budget.align(peak+margin,PAGE)
    step=(cap//8)//PAGE*PAGE
    old=budget.video_bytes(640,480,color_bpp,back_buffers,depth_bpp,msaa)
    new=budget.video_bytes(1280,720,color_bpp,back_buffers,depth_bpp,msaa)
    delta=max(0,math.ceil(sum(new.values())-sum(old.values())))
    limit=min(step,max(0,cap-floor),(delta//PAGE)*PAGE)
    maximum=(limit//PAGE)*PAGE if cap%PAGE==0 else 0
    reduction=maximum//trial_divisor//PAGE*PAGE
    return {"schema":"xbetune-heap-reduction-plan-v1","source_sha256":identity["source_sha256"],
            "diagnostic_sha256":identity["patched_sha256"],"ram_mib":ram_mib,
            "capacity_bytes":cap,"peak_observed_bytes":peak,"retained_headroom_bytes":margin,
            "checkpoint_count":len(STAGES),"recognized_writers":n,"observations":previous["observations"],
            "checkpoint_peak_increases":growth,"largest_checkpoint_peak_increase_bytes":largest_growth,
            "estimated_extra_video_bytes":delta,"proposed_test_capacity_bytes":cap-reduction,
            "nominal_capacity_reduction_bytes":reduction,
            "maximum_trial_reduction_bytes":maximum,"trial_divisor":trial_divisor,
            "available_trial_reductions_bytes":list(reduction_steps(maximum)),
            "remaining_estimated_video_delta_bytes":max(0,delta-reduction),
            "graphics_assumptions":{"color_bpp":color_bpp,"depth_bpp":depth_bpp,"msaa":msaa,"back_buffers":back_buffers},
            "status":"review_only" if reduction else "no_reduction_candidate",
            "warning":"Untested paths, resets, allocator overhead, fragmentation and future peaks remain unknown. Nominal arena capacity reduction is not measured physical RAM recovery. No patch generated."}

def describe(p):
    def fmt(v):return f"{v/MIB:.3f} MiB"
    return "\n".join(["Heap reduction research plan — review only",
        f"Recognized writers exercised: {p['recognized_writers']}; checkpoints: {p['checkpoint_count']}",
        f"Current capacity: {fmt(p['capacity_bytes'])}",
        f"Highest observed extent: {fmt(p['peak_observed_bytes'])}",
        f"Retained margin policy: {fmt(p['retained_headroom_bytes'])} above observed peak",
        f"Largest increase between checkpoints: {fmt(p.get('largest_checkpoint_peak_increase_bytes',0))}",
        f"Proposed first test capacity: {fmt(p['proposed_test_capacity_bytes'])}",
        f"Nominal capacity reduction: {fmt(p['nominal_capacity_reduction_bytes'])}",
        "Available bounded trials: "+(", ".join(fmt(v) for v in p.get("available_trial_reductions_bytes",[])) or "none"),
        f"Estimated additional 720p surface memory: {fmt(p['estimated_extra_video_bytes'])}",
        f"Remaining estimated delta if reduction were reclaimed: {fmt(p['remaining_estimated_video_delta_bytes'])}",
        "",p["warning"],
        "First validate any later reduction independently at original resolution on identical hardware. Then test the separate 720p change."])
