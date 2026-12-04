"""Bounded 720p output / smaller linear render texture experiments.

This is deliberately not a general native resolution patch. Require a
single conditional composite path, exact checked allocation and viewport
immediates and literal texel UVs. Preserve output geometry and format.
"""
import struct
from dataclasses import replace
from .patch import Recipe
from .texture_composite_paths import scan,LINEAR_COLOR
from .research_patch import _checked_immediate
from .display_compatibility import COLOR,DEPTH

TARGET=(1280,720)
SCALES=((1152,648),(1024,576),(960,540))
LINEAR_DEPTH=(0x2e,0x2f,0x30,0x31)

def _variants(x,res,*,target=TARGET,cable="component",parent_recipes=()):
    from .test_lab import Experiment
    if target!=TARGET or cable!="component" or getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():return []
    refs=getattr(res,"xrefs",None)
    if not isinstance(refs,dict):return []
    result=scan(x,res)
    if result["truncated"]:return []
    leads=[r for r in result["rows"] if r["kind"]=="explicit_viewport_composite"]
    if len(leads)!=1:return []
    r=leads[0];geo=r["geometry"];iv=r["internal_viewport"];ov=r["output_viewport"]
    if (r["dimensions"]!=list(TARGET) or r["output_dimensions"]!=list(TARGET)
        or r["format"] not in LINEAR_COLOR or not geo["texel_uv_literals"] or geo["uv_extent"]!=list(TARGET)):return []
    # Both viewports must have explicit checked sites. The output viewport
    # and all output geometry are intentionally excluded from edits.
    depth=r.get("depth")
    if depth is not None and (depth["dimensions"]!=list(TARGET) or depth["format"] not in LINEAR_DEPTH):return []
    groups=[r["creation_sites"],iv["sites"]]+([depth["creation_sites"]] if depth else [])+[ov["sites"]]
    sites=[s for g in groups for s in g]
    if any(s is None for s in sites):return []
    for g in groups:
        if [s["imm"] for s in g]!=list(TARGET):return []
    for s in sites:
        if not _checked_immediate(x,s):return []
        sec=x.section_of_va(s["imm_va"])
        if not sec or not sec.executable or not sec.flags&2 or s["imm_va"]+4>sec.vaddr+min(sec.vsize,sec.raw_size):return []
    # Viewport storage must not overlap handle slots, even if all observed
    # immediate writes are disjoint. A shared viewport slot is allowed only
    # when independently rewritten by the two checked calls.
    viewport_words={iv["slot"]+i*4 for i in range(6)}|{ov["slot"]+i*4 for i in range(6)}
    if viewport_words.intersection(r["handle_slots"]):return []
    addresses=sorted(s["imm_va"] for s in sites)
    if any(b<a+4 for a,b in zip(addresses,addresses[1:])):return []
    start,end=r["region_start"],r["call_va"]
    if not all(start<=s["insn_va"]<end for s in sites):return []
    # Reject decoded references outside the straight-line observation,
    # including other users of the static vertex block. Absence of a
    # reference is not proof against dynamic aliasing; hardware test required.
    vertex=geo["vertex_va"]
    related=set(r["handle_slots"])|{iv["slot"]+i*4 for i in range(6)}|{ov["slot"]+i*4 for i in range(6)}|set(range(vertex,vertex+96,4))
    for a in related:
        values=refs.get(a,())
        if len(values)>256 or any(not start<=v<=end for v in values):return []
    if not refs.get(vertex) or not all(refs.get(a) for a in r["handle_slots"]):return []
    if len(set(refs[vertex]))!=1 or not ov["call_va"]<refs[vertex][0]<r["draw_call"]:return []
    # Only one recognized rendering texture and no competing linked
    # creation/viewport path in this observation. Source output stays 720p.
    display=[f for f in getattr(res,"findings",()) if f.category=="resolution_setup" and f.data.get("linked")]
    if not display or any((f.data.get("width"),f.data.get("height"))!=TARGET for f in display):return []
    from .internal_resolution import pair,overlaps
    display_sites=[]
    for f in display:
        p=pair(x,f)
        if not p:return []
        display_sites.extend(p)
    if overlaps([(a,a+4) for a in addresses],display_sites):return []
    # Parent changes must not affect the recognized compositor, its static
    # resource/viewport storage, geometry, or output resolution immediates.
    # Never splice a reduction into an already altered rendering path.
    if parent_recipes:
        f=getattr(res,"funcs",{}).get(r["function_va"])
        if f is None or not 0<f.size<=4096*15:return []
        protected=[(r["function_va"],r["function_va"]+f.size),(vertex,vertex+96)]+display_sites
        protected.extend((a,a+4) for a in related)
        if overlaps([(v.va,v.va+len(v.new)) for v in parent_recipes],protected):return []
    raw=x.read_va(vertex,96)
    if raw is None or len(raw)!=96:return []
    verts=list(struct.iter_unpack("<6f",raw))
    uv_sites=[]
    for i,v in enumerate(verts):
        if v[4]==TARGET[0]:uv_sites.append((vertex+i*24+16,0))
        if v[5]==TARGET[1]:uv_sites.append((vertex+i*24+20,1))
    if len(uv_sites)!=4:return []
    out=[]
    for w,h in SCALES:
        dims=(w,h);recipes=[];group=f"internal-composite-{w}x{h}"
        for j,s in enumerate(sites[:-2]):
            axis=j%2;old=struct.pack("<I",s["imm"]);new=struct.pack("<I",dims[axis])
            if x.read_va(s["imm_va"],4)!=old:return []
            recipes.append(Recipe(f"{group}-{j}","Internal texture / viewport dimension",s["imm_va"],old,new,
                                  category="internal resolution",group=group,confidence="probable"))
        for j,(a,axis) in enumerate(uv_sites):
            old=struct.pack("<f",float(TARGET[axis]));new=struct.pack("<f",float(dims[axis]))
            if x.read_va(a,4)!=old:return []
            recipes.append(Recipe(f"{group}-uv-{j}","Coordinate matching linear texture texel extent",a,old,new,
                                  category="internal resolution",group=group,confidence="probable"))
        # A named group alone does not require all members in PatchSession.
        # Explicit mutual dependencies make partial application invalid.
        ids=[v.id for v in recipes]
        for v in recipes:v.depends_on=[i for i in ids if i!=v.id]
        e=Experiment(group,f"Experimental internal {w} × {h} (720p output)",
            "Reduce one recognized linear render texture, its internal viewport and texel UVs"+(" and matching depth surface" if depth else "")+". Preserve the 720p output viewport and quad geometry.",
            "ready",("One conditional level-zero texture composite, explicit internal and output viewports, checked literal texel coordinates and "+("one explicit matching depth surface." if depth else "null depth arguments."),),
            ("Research experiment only: test the same scene, HUD, geometry, sampling and actual output on hardware. Dynamic aliases, projection, shader behavior and physical allocation remain unverified.",),
            tuple(recipes),"probable",("internal texture","internal viewport","composite texel UV")+(("paired depth surface",) if depth else ()),TARGET,
            estimated_color_savings_bytes=(TARGET[0]*TARGET[1]-w*h)*COLOR[r["format"]],
            estimated_depth_savings_bytes=(TARGET[0]*TARGET[1]-w*h)*DEPTH[depth["format"]] if depth else None)
        out.append(e)
    return out

def variants(x,res,*,target=TARGET,cable="component"):
    from .test_lab import preflight
    return [e for e in _variants(x,res,target=target,cable=cable) if not preflight(x,res,e)[0]]

RECOVERY_PREFIX="research-memory-recovery-composite-"

def is_composite(r):
    return (r.group or "").startswith("internal-composite-") or r.id.startswith("internal-composite-")

def recovery_key(recipes):
    from .reports import plan_hash
    return RECOVERY_PREFIX+plan_hash(recipes)[:16]

def recovery_variants(x,res,parent,*,cable="component"):
    """Add one whole composite group to an independently reconstructed parent.

    Caller must supply a failed exact local parent and eligible diagnostic
    evidence. This function does not grant authority based on telemetry.
    """
    from .test_lab import preflight as lab_preflight
    if not getattr(parent,"ready",False) or not parent.recipes or parent.target!=TARGET or any(is_composite(r) for r in parent.recipes):return []
    out=[]
    for inner in _variants(x,res,target=parent.target,cable=cable,parent_recipes=parent.recipes):
        recipes=tuple(parent.recipes)+inner.recipes
        e=replace(inner,key=recovery_key(recipes),title=inner.title+" · recovery",
                  description="Retain the exact failed parent edits and test one independently checked coordinated internal-resolution reduction.",
                  recipes=recipes,evidence=parent.evidence+inner.evidence,
                  warnings=parent.warnings+inner.warnings,
                  touched=tuple(sorted(set(parent.touched)|set(inner.touched))))
        if not lab_preflight(x,res,e)[0]:out.append(e)
    return out

def preflight(x,res,experiment):
    """Reconstruct the complete exact reviewed composite group, not just a label."""
    recovery=experiment.key.startswith(RECOVERY_PREFIX)
    if not recovery and not experiment.key.startswith("internal-composite-") and not any(is_composite(r) for r in experiment.recipes):return []
    def identity(r):
        return (r.id,r.va,r.expected,r.new,r.group,r.category,tuple(sorted(r.depends_on)))
    parent=tuple(r for r in experiment.recipes if not is_composite(r)) if recovery else ()
    if recovery and (not parent or recovery_key(experiment.recipes)!=experiment.key):
        return ["Internal composite recovery requires a complete identified parent and group."]
    selected=sorted(identity(r) for r in experiment.recipes if not recovery or is_composite(r))
    if not any((recovery or e.key==experiment.key) and sorted(identity(r) for r in e.recipes)==selected
               for e in _variants(x,res,target=experiment.target,parent_recipes=parent)):
        return ["Internal composite experiment must match the complete reconstructed coordinated recipe group."]
    return []


def scoped_recovery(x,res,parent,history,session,report,retest=None):
    """Single-XBE guided flow: require local matching report and reproduced parent."""
    from .failure_diagnosis import matched,matched_retest
    from .memory_recovery import FAILURES
    from .reports import plan_hash
    from .patch import PatchSession,PatchError
    from .xbe import Xbe
    from .runtime_graphics import digest_recipes
    if (history.get("outcome") not in FAILURES or history.get("report_id") not in session.get("reports",())
        or history.get("key")!="plan:"+plan_hash(parent.recipes)
        or session.get("hardware",{}).get("cable")!="component"
        or session.get("source_sha256")!=x.sha256()):return []
    direct=matched(report,history,session["source_sha256"],session["hardware"])
    if direct is None:return []
    hint=matched_retest(retest,history,report,session) if retest else None
    if not (direct["memory_priority"] or direct["code"] in ("surface_creation_error","paired_surface_error") or
            (hint and hint["memory_priority"])):return []
    try:
        trial=PatchSession(Xbe(bytes(x.data)),res)
        trial.apply(list(parent.recipes),allow_warnings=True)
        trial.apply(digest_recipes(x,trial.xbe))
        if trial.xbe.sha256()!=history.get("sha256"):return []
    except (PatchError,ValueError,TypeError,AttributeError,KeyError):return []
    return recovery_variants(x,res,parent)
