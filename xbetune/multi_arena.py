"""Two independently tested arena reductions, rebuilt from original bytes.

Component measurements are eligibility evidence only, never additive savings.
The combined heap-only output must pass its own matched physical-page test.
"""
import json,re
from pathlib import Path
from dataclasses import replace
from itertools import combinations,islice
from . import heap_reduction as H,heap_comparison as C,arena_capacity,arena_multi,reports
from .analysis import Analyzer
from .runtime_graphics import checked_session
from .xbe import Xbe
from .patch import PatchError

STAGE="multi-arena-reduction-only"
DIRECTORY="multi-heap"
MAX_SESSIONS=24
RELATIVE=re.compile(r"(?:(?:arena-[0-9a-f]{8}/)?(?:trial-[0-9]+/)?)pair/guided-session-[0-9a-f]+\.json")

def local_session(root,relative):
    if not isinstance(relative,str) or not RELATIVE.fullmatch(relative):raise ValueError("Invalid component session path")
    root=Path(root).resolve();p=root
    for part in relative.split("/"):
        p=p/part
        if p.is_symlink():raise ValueError("Linked component evidence is not supported")
    if not p.is_file():raise ValueError("Missing component session")
    return p

def component(x,res,root,relative):
    from . import paired_pages,guided_heap
    path=local_session(root,relative)
    trial=path.parent.parent
    manifest=trial/"reduced.xbe.xbetune-lab.json"
    meta=H.load_json(manifest)
    if meta.get("stage")!="arena-reduction-only":raise ValueError("Component must be a single arena")
    ids,_,recipes=C.identity(x,res,manifest,with_recipes=True)
    arena_dir=trial.parent if trial.name.startswith("trial-") else trial
    d=H.source_identity(x,res,arena_dir/"arena.xbe.xbetune-probe.json")
    measurements=H.load_json(arena_dir/"arena-checkpoints.json")
    if measurements.get("schema")!="xbetune-recovery-checkpoints-v1" or measurements.get("source_sha256")!=x.sha256():raise ValueError("Component checkpoint identity changed")
    old=meta["heap_reduction_plan"];settings=old["graphics_assumptions"]
    if not isinstance(settings,dict) or set(settings)!={"color_bpp","depth_bpp","msaa","back_buffers"}:raise ValueError("Invalid graphics assumptions")
    plan=H.plan(d,measurements.get("samples"),attested=True,ram_mib=ids["ram_mib"],trial_divisor=old.get("trial_divisor",1),**settings)
    for k in ("capacity_bytes","proposed_test_capacity_bytes","nominal_capacity_reduction_bytes","estimated_extra_video_bytes","diagnostic_sha256"):
        if old.get(k)!=plan[k]:raise ValueError("Component plan no longer matches checkpoint evidence")
    group=[a for a,pairs in arena_multi.groups(x,res) if pairs[0][0]==d["first_writer"] and recipes[0].id==f"arena-reduction-{a.call:x}-size"]
    if len(group)!=1:raise ValueError("Component arena identity is ambiguous")
    pair=paired_pages.load_pair(x,res,manifest,path.parent/"pair.json")
    session=guided_heap.Session.restore(pair,path);r=session.result()
    if session.current is not None or r["environment"]!="original_xbox" or not r["all_checkpoints_worked"] or r["status"] not in ("partial_observed_recovery","review_hd_experiment") or not r["minimum_observed_delta_bytes"] or r["minimum_observed_delta_bytes"]<=0:
        raise ValueError("Component needs a complete successful physical-hardware comparison with positive measured recovery")
    return group[0],recipes,ids,plan,r

def compose(x,res,parts):
    if len(parts)!=2:raise ValueError("Exactly two arena components required")
    a,b=parts
    aa,ar,ai,ap,_=a;ba,br,bi,bp,_=b
    if aa.call==ba.call or {aa.base,aa.cursor,aa.end}&{ba.base,ba.cursor,ba.end} or set(aa.checked_bumps)&set(ba.checked_bumps):raise ValueError("Arena components are not independent")
    ram=ai["ram_mib"]
    nominal=ai["nominal_reduction_bytes"]+bi["nominal_reduction_bytes"]
    if ram!=bi["ram_mib"] or aa.capacity+ba.capacity>ram*H.MIB or nominal>ram*H.MIB//8:raise ValueError("Combined nominal capacity exceeds conservative RAM limit")
    recipes=tuple(ar)+tuple(br)
    if len(recipes)!=4 or len({r.id for r in recipes})!=4 or any(r.va<s.va+len(s.new) and s.va<r.va+len(r.new) for r,s in combinations(recipes,2)):raise ValueError("Component edits overlap")
    session=checked_session(x,recipes)
    before,limited=arena_capacity.scan(x,res)
    after,limited2=arena_capacity.scan(session.xbe,Analyzer(session.xbe,symbols=False).run())
    expected=[replace(v,capacity=ap["proposed_test_capacity_bytes"]) if v==aa else replace(v,capacity=bp["proposed_test_capacity_bytes"]) if v==ba else v for v in before]
    if limited or limited2 or aa not in before or ba not in before or sorted(expected,key=lambda v:v.call)!=sorted(after,key=lambda v:v.call):raise ValueError("Combined output changed unrelated arena evidence")
    ids={"source_sha256":x.sha256(),"patched_sha256":session.xbe.sha256(),"ram_mib":ram,"nominal_reduction_bytes":nominal,
         "estimated_extra_video_bytes":max(ai["estimated_extra_video_bytes"],bi["estimated_extra_video_bytes"])}
    return ids,session,recipes

def choices(root,x,res,ram):
    """Bounded local discovery; stored status is only a cheap prefilter."""
    root=Path(root)
    candidates=[]
    for path in islice(root.glob("**/guided-session-*.json"),MAX_SESSIONS):
        rel=path.relative_to(root).as_posix()
        if not RELATIVE.fullmatch(rel):continue
        try:
            snap=H.load_json(path)
            r=snap.get("comparison",{})
            if snap.get("complete") is not True or not isinstance(r,dict) or r.get("environment")!="original_xbox" or r.get("status") not in ("partial_observed_recovery","review_hd_experiment"):continue
            p=component(x,res,root,rel)
            if p[2]["ram_mib"]==ram:candidates.append((rel,p))
        except (OSError,ValueError,KeyError,TypeError,PatchError):continue
    candidates.sort(key=lambda v:(-v[1][4]["minimum_observed_delta_bytes"],v[0]))
    for a,b in combinations(candidates,2):
        try:compose(x,res,[a[1],b[1]])
        except (ValueError,RuntimeError,PatchError):continue
        return [a[0],b[0]]
    return None

def export(x,res,root,refs,*,reviewed=False):
    if reviewed is not True:raise ValueError("Review both arena consumers before preparing a combined trial")
    root=Path(root).resolve()
    if not isinstance(refs,list) or len(refs)!=2 or refs[0]==refs[1]:raise ValueError("Two distinct component sessions required")
    ids,session,recipes=compose(x,res,[component(x,res,root,r) for r in refs])
    trial=root/DIRECTORY;trial.mkdir()
    m={"schema":"xbetune-lab-v1","stage":STAGE,"active_mode":"original","target_resolution":[],"quality":"UNVERIFIED",
       **ids,"output_filename":"reduced.xbe","components":refs,"patch_ids":[r.id for r in recipes],"plan_sha256":reports.plan_hash(recipes),
       "warnings":["Combined heap-only trial. Independent memory savings are not additive; repeat all matched original-mode checkpoints."]}
    try:
        (trial/"reduced.xbe").write_bytes(session.xbe.data)
        for name,obj in (("reduced.xbe.xbetune-lab.json",m),("reduced.xbe.xbetune-patch.json",session.journal())):
            with (trial/name).open("x",encoding="utf-8") as f:json.dump(obj,f,indent=2)
    except Exception:
        import shutil
        shutil.rmtree(trial);raise
    return trial/"reduced.xbe.xbetune-lab.json"

def identity(x,res,path,*,with_recipes=False):
    path=Path(path)
    if path.parent.name!=DIRECTORY or path.name!="reduced.xbe.xbetune-lab.json" or path.parent.is_symlink():raise ValueError("Invalid combined trial location")
    m=H.load_json(path);refs=m.get("components")
    if m.get("schema")!="xbetune-lab-v1" or m.get("stage")!=STAGE or m.get("active_mode")!="original" or m.get("target_resolution")!=[] or m.get("output_filename")!="reduced.xbe" or not isinstance(refs,list) or len(refs)!=2 or refs[0]==refs[1]:raise ValueError("Invalid combined trial manifest")
    ids,session,recipes=compose(x,res,[component(x,res,path.parent.parent,r) for r in refs])
    actual=Xbe.load(str(path.with_name("reduced.xbe")))
    if any(m.get(k)!=v for k,v in ids.items()) or m.get("patch_ids")!=[r.id for r in recipes] or m.get("plan_sha256")!=reports.plan_hash(recipes) or actual.sha256()!=session.xbe.sha256():raise ValueError("Combined trial identity changed")
    return (ids,actual,recipes) if with_recipes else ids
