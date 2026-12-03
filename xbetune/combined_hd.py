"""Separate, manually approved HD experiment based on matched heap evidence.

No automatic optimizer promotion, no claim of native pixels or proven
compatibility. Export from the original with both sets of exact recipes.
"""
import math
import struct
from dataclasses import replace
from . import heap_comparison as C,paired_pages,guided_heap,test_lab,budget,arena_capacity
from .analysis import Analyzer
from .memory_recovery import COLOR_BPP
from .plan import MSAA_CODES
from .research_patch import _checked_immediate
from .runtime_graphics import checked_session
from .reports import plan_hash
from .patch import PatchError

MIB=1024*1024
HEADROOM=2*MIB
SAMPLES={MSAA_CODES[k]:n for k,n in (("none",1),("2x",2),("4x",4),("9x",9))}

def gate(session):
    result=session.result()
    if session.current is not None or result["environment"]!="original_xbox" or result["status"]!="review_hd_experiment" or not result["all_checkpoints_worked"]:
        raise PatchError("Requires a complete successful matched original Xbox comparison with sufficient observed recovery")
    return result

def estimated_cost(x,res,display):
    """One exact linked 640x480 PP; no guessed defaults for buffer/MSAA.

    Conservatively count a 32-bit depth surface even if auto-depth is off.
    Unknown extra surfaces/allocator overhead remain outside this estimate.
    """
    if display.target!=(1280,720) or display.key!="display" or not display.ready:
        raise PatchError("Requires the conservative 720p display stage")
    edits={(r.va,r.expected,r.new) for r in display.recipes}
    matches=[]
    for f in res.findings:
        if f.category!="resolution_setup" or not f.data.get("linked"):continue
        sites={v["role"]:v for v in f.data.get("sites",())}
        fields=f.data.get("fields") or {}
        values={}
        for role in ("width","height","BackBufferFormat","BackBufferCount","MultiSampleType"):
            site=sites.get(role)
            if not site or not _checked_immediate(x,site):break
            val=site["imm"];raw=struct.pack("<I",val)
            if x.read_va(site["imm_va"],4)!=raw or (role not in ("width","height") and fields.get(role)!=val):break
            values[role]=val
        if len(values)!=5 or (values["width"],values["height"])!=(640,480):continue
        if not all((sites[role]["imm_va"],struct.pack("<I",values[role]),struct.pack("<I",target)) in edits for role,target in (("width",1280),("height",720))):continue
        fmt,n,ms=(values[k] for k in ("BackBufferFormat","BackBufferCount","MultiSampleType"))
        if fmt not in COLOR_BPP or n not in (1,2,3) or ms not in SAMPLES:continue
        # Reject any changes to these settings in the display recipe set.
        if any(r.va<sites[k]["imm_va"]+4 and sites[k]["imm_va"]<r.va+len(r.new) for k in ("BackBufferFormat","BackBufferCount","MultiSampleType") for r in display.recipes):continue
        matches.append((COLOR_BPP[fmt],n,SAMPLES[ms]))
    if len(matches)!=1:raise PatchError("No unique fully decoded 640x480 presentation setup matches the display edits")
    # Refuse any additional edited linked presentation structure. Unknown
    # render targets are still a runtime risk, not covered by this estimate.
    for f in res.findings:
        if f.category!="resolution_setup":continue
        sites={v["role"]:v for v in f.data.get("sites",())}
        count=sum(any(r.va<s["imm_va"]+4 and s["imm_va"]<r.va+len(r.new) for r in display.recipes)
                  for k,s in sites.items() if k in ("width","height") and "imm_va" in s)
        if count and not f.data.get("linked"):raise PatchError("Additional unlinked presentation edit")
    # Count each edited dimension pair only once; overlapping findings
    # were refused above by the unique-match requirement.
    touched=set()
    for f in res.findings:
        if f.category!="resolution_setup":continue
        for s in f.data.get("sites",()):
            if s.get("role") in ("width","height") and any(r.va==s.get("imm_va") for r in display.recipes):touched.add(s["imm_va"])
    if len(touched)!=2:raise PatchError("Multiple or incomplete presentation dimension edits")
    bpp,n,ms=matches[0]
    old=sum(budget.video_bytes(640,480,bpp,n,4,ms).values())
    new=sum(budget.video_bytes(1280,720,bpp,n,4,ms).values())
    return math.ceil(new-old)

def evidence_budget(result,cost):
    if type(cost)!=int or cost<=0:raise PatchError("Invalid recalculated video cost")
    required=max(cost,result["estimated_extra_video_bytes"])
    if result["minimum_observed_delta_bytes"]<required:
        raise PatchError("Lowest observed recovery does not cover recalculated extra video memory")
    if min(r["reduced_free_pages"]*4096 for r in result["rows"])<required+HEADROOM:
        raise PatchError("Insufficient observed absolute free memory for video increase plus 2 MiB reserve")
    return required

def prepare(x,res,manifest,pair_path,session_path):
    pair=paired_pages.load_pair(x,res,manifest,pair_path)
    session=guided_heap.Session.restore(pair,session_path)
    result=gate(session)
    ids,reduced,heap_recipes=C.identity(x,res,manifest,with_recipes=True)
    if any(pair[k]!=v for k,v in ids.items()):raise PatchError("Heap experiment identity changed")
    rr=Analyzer(reduced,symbols=False).run()
    ram=ids["ram_mib"]
    if ram not in (64,128):raise PatchError("Combined Test Lab currently supports 64/128 MiB only")
    display=test_lab.experiments(res,ram_mb=ram,active_mode="480p",cable="component")[0]
    second=test_lab.experiments(rr,ram_mb=ram,active_mode="480p",cable="component")[0]
    if not display.ready or not second.ready or plan_hash(display.recipes)!=plan_hash(second.recipes):
        raise PatchError("Independent original/reduced scans do not agree on the conservative 720p display plan")
    if test_lab.preflight(x,res,display)[0] or test_lab.preflight(reduced,rr,second)[0]:
        raise PatchError("Display plan preflight failed")
    cost=estimated_cost(x,res,display)
    required=evidence_budget(result,cost)
    combined=replace(display,key="arena-reduction-display-720p",title="Experimental heap reduction + 720p display",
        description="Isolated combined test from original executable; no instrumentation.",
        recipes=heap_recipes+display.recipes,touched=tuple(sorted(set(display.touched)|{"arena-reduction"})),
        evidence=display.evidence+(f"Matched original-mode diagnostic comparison: {result['minimum_observed_delta_bytes']} bytes minimum observed improvement.",
            f"Recalculated extra video estimate: {required} bytes; at least 2 MiB observed reserve.",
            f"Isolated heap test SHA256: {ids['patched_sha256']}.",
            "All scheduled matched checkpoints reported functional on original Xbox; evidence is operator-attested."),
        warnings=display.warnings+("Combined output is untested. No proof of native rendering, contiguous space, or future heap safety.",))
    errors,_=test_lab.preflight(x,res,combined)
    if errors:raise PatchError("; ".join(errors))
    trial=checked_session(x,combined.recipes).xbe
    # No unrelated changes: direct combined result must equal applying
    # the independently revalidated display plan to the isolated heap copy.
    if trial.sha256()!=checked_session(reduced,second.recipes).xbe.sha256():
        raise PatchError("Combined output differs from staged application")
    before,limited=arena_capacity.scan(reduced,rr)
    after,limited2=arena_capacity.scan(trial,Analyzer(trial,symbols=False).run())
    if limited or limited2 or before!=after:raise PatchError("Combined graphics edits changed recognized arena evidence")
    return combined,ram

def export(x,res,manifest,pair_path,session_path,output,*,approved=False):
    if approved is not True:raise PatchError("Explicit approval of separate unverified HD experiment required")
    exp,ram=prepare(x,res,manifest,pair_path,session_path)
    return test_lab.save_experiment(x,res,exp,output,ram_mb=ram,active_mode="480p",cable="component")
