"""Convert exact local emulator observations into bounded, reversible trials.

Measurements guide experiments, not a universal proof of safe capacity or
native rendering. Reconstruct original-relative edits; never reuse guest
addresses as patch addresses. Every trial undergoes normal lab preflight.
"""
from dataclasses import replace
import struct
from .patch import Recipe,PatchError
from . import test_lab as lab,arena_capacity as AC,native_runtime_probe as RP
from .native_continuation import emulated_observations

def observations(x,s,kind):
    return [v for v in emulated_observations(s) if v.get("kind")==kind
            and v.get("original_game_sha256")==x.sha256()
            and v.get("environment")=="xemu" and v.get("disc_readback_verified") is True
            and v.get("live_hook_and_payload_verified") is True
            and v.get("sample_window_complete") is True
            and v.get("runtime_fault_observed") is False and not v.get("fault_flags")
            and type(v.get("sample_count"))==int and v["sample_count"]>=3
            and v.get("ram_profile_mib")==s.get("hardware",{}).get("ram_mb")]

def capacity_trial(cap,peak):
    if type(cap)!=int or type(peak)!=int or not 0<peak<cap or cap%4096:return None
    # Keep at least 2 MiB and 25% additional measured peak as headroom;
    # reduce no more than one eighth of the original capacity or 4 MiB.
    floor=peak+max(2*1024*1024,(peak+3)//4)
    cut=min(cap//8,4*1024*1024,cap-floor)//4096*4096
    return cap-cut if cut>=256*1024 else None

def arena_sites(x,res,a):
    ins=res.disasm_function(a.call)
    i=next((i for i,v in enumerate(ins) if v[0]==a.call),-1)
    if i<1 or i+4>=len(ins):return None
    init=ins[i-1:i+5]
    # Automatic capacity mutation is intentionally limited to a one-argument
    # contiguous allocator. Multi-argument physical windows and pool tags
    # remain observation-only until separately validated.
    from .allocation_lifetime import exact_call
    if not exact_call(x,init[1],165):return None
    old=struct.pack("<I",a.capacity)
    if x.read_va(init[0][0],5)!=b"\x68"+old or x.read_va(init[4][0],6)!=b"\x8d\x88"+old:return None
    # Every known absolute reference must belong to this exact initializer
    # or a recognized checked writer. Reject escapes and unknown consumers.
    allowed={a.base:{init[2][0]},a.cursor:{init[3][0]},a.end:{init[5][0]}}
    largest=0
    for bump in a.checked_bumps:
        code=res.disasm_function(bump)
        j=next((j for j,v in enumerate(code) if v[0]==bump),-1)
        if j<0 or j+5>=len(code):return None
        p=code[j:j+6]
        step=AC.bump_increment(x.read_va(p[1][0],p[1][1]))
        if not step:return None
        largest=max(largest,step)
        allowed[a.cursor].update((p[0][0],p[5][0]));allowed[a.end].add(p[3][0])
    if not isinstance(getattr(res,"xrefs",None),dict) or any(set(res.xrefs.get(va,()))!=refs for va,refs in allowed.items()):return None
    return init[0][0]+1,init[4][0]+2,largest

def arena_trials(x,res,s):
    samples=observations(x,s,"arena_highwater_observation")
    if not samples:return []
    specs=RP.arena_specs(x,res);arenas,cut=AC.scan(x,res)
    if cut:return []
    out=[]
    for spec in specs:
        a=next((a for a in arenas if a.call==spec["allocation_call_va"]),None)
        matches=[v for v in samples if v.get("arena_call_va")==spec["allocation_call_va"]
                 and v.get("capacity_bytes")==spec["capacity_bytes"]
                 and v.get("writer_store_vas")==[p[0] for p in spec["stores"]]
                 and v.get("observed_writers")==len(spec["stores"])
                 and len(v.get("writer_observations") or [])==len(spec["stores"])
                 and all(type(n)==int and n>0 for n in v["writer_observations"])]
        if not a or not matches:continue
        peaks=[v.get("peak_observed_bytes") for v in matches]
        if any(type(p)!=int or not 0<p<=a.capacity for p in peaks):continue
        peak=max(peaks);new=capacity_trial(a.capacity,peak)
        sites=arena_sites(x,res,a)
        if not sites or new is None or new<peak+sites[2]:continue
        from .memory_trial_policy import capacities
        for new in capacities(a.capacity,new):
            # Only exact original immediate size and matching exclusive end.
            old=struct.pack("<I",a.capacity);replacement=struct.pack("<I",new)
            group=f"runtime-arena-{a.call:x}-{new:x}"
            ids=[group+"-size",group+"-end"]
            recs=tuple(Recipe(ids[i],desc,va,old,replacement,category="original-mode heap capacity",group=group,
                              depends_on=[ids[1-i]],confidence="probable",rationale="Matched observed checked arena and original immediate bounds.")
                       for i,(desc,va) in enumerate(zip(("Reduce backing allocation","Coordinate exclusive end"),sites[:2])))
            exp=lab.Experiment("original-mode-memory-optimization",f"Measured arena trial: {(a.capacity-new)//1024} KiB smaller",
                "Reduce only the observed linear arena at original resolution.","ready",
                (f"Peak {peak} bytes of {a.capacity}; all recognized writers observed; proposed capacity {new}.",),
                ("Emulator sampling is not exhaustive gameplay coverage. Physical RAM gain is unmeasured; verify transitions and extended gameplay.",),
                recs,"probable",("arena_capacity",),(640,480))
            if not lab.preflight(x,res,exp)[0]:out.append(exp)
    return out

def pair_edits(x,f,target,group):
    from .internal_resolution import pair,dimensions
    spans=pair(x,f);dims=dimensions(f)
    if not spans or not dims:return None
    recs=[]
    for i,((va,end),old,new) in enumerate(zip(spans,dims,target)):
        if old!=new:recs.append(Recipe(f"{group}-{va:x}",f"Coordinate observed {f.category} dimension",va,struct.pack("<I",old),struct.pack("<I",new),
                                  category="runtime-coordinated graphics",group=group,confidence="probable",
                                  rationale="Runtime-correlated target plus independently decoded original immediate."))
    return recs

def render_trials(x,res,s,target=(1280,720),ram=64,cable="component"):
    samples=observations(x,s,"surface_graph_observation")
    if not samples or cable!="component" or target!=(1280,720):return []
    from .static_surface_dependencies import scan
    from .internal_resolution import dimensions
    static=scan(x,res)
    if static["truncated"]:return []
    base=lab.experiments(res,target=target,ram_mb=ram,active_mode="auto",cable=cable)[0]
    if not base.ready:return []
    displays=[f for f in res.findings if f.category=="resolution_setup" and f.data.get("linked")]
    if len(displays)!=1:return []
    original=dimensions(displays[0])
    if original not in ((640,480),(720,480),(640,576),(720,576)):return []
    findings=[f for f in res.findings if f.category=="render_target" and dimensions(f)==original]
    if not findings:return []
    out=[]
    for sample in samples:
        if sample.get("surface_graph_ambiguities",0) or sample.get("surface_graph_stable_samples",0)<2:continue
        graph=sample.get("render_targets") or []
        if not any(v.get("role")=="backbuffer" and tuple(v.get("dimensions",()))==original for v in graph):continue
        group="runtime-coordinated-targets";recs=list(base.recipes);matched=set();viewport_calls=set();failed=False
        for f in findings:
            rows=[v for v in static["rows"] if v["creation_call_va"]==f.va and tuple(v["dimensions"])==original]
            if len(rows)!=1:failed=True;break
            row=rows[0];events=row["events"]
            # Unresolved consumer/alias/copy or cross-function references block
            # enlargement, even when the latest pointer matches.
            if row["alias_slots"] or row["external_slot_reference_count"] or row["reference_inventory_incomplete"] or row["events_truncated"] or row["whole_surface_copy"] or any(e["kind"] in ("opaque_argument","flow_lost","slot_overwrite","copy_source","copy_destination","viewport_unknown","viewport_exceeds_surface","viewport_other_dimensions") for e in events):
                failed=True;break
            edges=[v for v in graph if v.get("creation_call_va")==f.va and tuple(v.get("dimensions",()))==original and v.get("format")==row["format"] and v.get("pointer_correlation_observed") is True and v.get("role") in ("color","depth")]
            if len(edges)!=1:failed=True;break
            edge=edges[0];role=edge["role"]
            if edge.get("texture_backed"):failed=True;break # texture consumers/mip dependencies not yet closed
            if not row["observed_"+role+"_binding"]:failed=True;break
            if not any(e["kind"]==("render_target_bindings" if role=="color" else "depth_binding") and e["call_va"]==edge["binding_call_va"] for e in events):failed=True;break
            additions=pair_edits(x,f,target,group)
            if additions is None:failed=True;break
            recs.extend(additions);matched.add(f.va)
            viewport_calls.update(e["call_va"] for e in events if e["kind"]=="viewport_dimensions_match")
        if failed or not matched or not viewport_calls:continue
        # Do not silently leave an observed same-size bound surface unedited.
        if any(v.get("role") in ("color","depth") and tuple(v.get("dimensions",()))==original and v.get("creation_call_va") not in matched for v in graph):continue
        for call in sorted(viewport_calls):
            vs=[f for f in res.findings if f.category=="viewport_setup" and f.va==call and f.data.get("linked") and dimensions(f)==original]
            if len(vs)!=1 or not any(v.get("call_va")==call and v.get("origin")==[0,0] and tuple(v.get("dimensions",()))==original for v in sample.get("runtime_viewports",[])):failed=True;break
            additions=pair_edits(x,vs[0],target,group)
            if additions is None:failed=True;break
            recs.extend(additions)
        if failed:continue
        dedup={}
        for r in recs:
            if r.va in dedup and (r.expected,r.new)!=(dedup[r.va].expected,dedup[r.va].new):failed=True;break
            dedup.setdefault(r.va,r)
        if failed or len(dedup)==len(base.recipes):continue
        ids={r.id for r in dedup.values()}
        if any(not set(r.depends_on)<=ids for r in dedup.values()):continue
        # All additional coordinated edits form one atomic group.
        newids={r.id for r in dedup.values() if r.group==group}
        recs=tuple(replace(r,depends_on=sorted((newids-{r.id})|set(r.depends_on))) if r.group==group else r for r in dedup.values())
        exp=replace(base,key="research-runtime-targets",title="Runtime-correlated 720p target and viewport reconstruction",
                    description="Coordinate observed target creations and viewport dimensions with output.",
                    recipes=recs,touched=tuple(base.touched)+("runtime-correlated targets",),
                    evidence=tuple(base.evidence)+("Exact observed creation/descriptor/binding and viewport links agree with original decoded sites.",),
                    warnings=tuple(base.warnings)+("Partial runtime graph; tiling, sampling, pitch, lifetime and native raster remain unverified.",))
        if not lab.preflight(x,res,exp)[0]:out.append(exp)
    return out[:2]

HEAP_PREFIX="research-runtime-heap-"
HEAP_CATEGORY="original-mode heap capacity"

def split_heap(x,res,experiment):
    """Reconstruct an independent atomic heap pair before strict HD checks.

    This is structural validation only. The planner still requires a local
    working original-mode trial before selecting a combined experiment.
    """
    rows=tuple(r for r in experiment.recipes if r.category==HEAP_CATEGORY or (r.group or "").startswith("runtime-arena-"))
    prefixed=experiment.key.startswith(HEAP_PREFIX)
    if not rows:
        if prefixed:raise PatchError("Combined heap trial has no heap group")
        return experiment
    if len(rows)!=2 or any(r.category!=HEAP_CATEGORY for r in rows):raise PatchError("Heap reduction requires exactly two coordinated edits")
    arenas,truncated=AC.scan(x,res)
    if truncated:raise PatchError("Arena scan incomplete")
    valid=False
    for a in arenas:
        if a.ambiguous or not a.checked_bumps or a.capacity%4096:continue
        sites=arena_sites(x,res,a)
        if not sites or {r.va for r in rows}!=set(sites[:2]):continue
        if any(r.expected!=struct.pack("<I",a.capacity) or len(r.new)!=4 for r in rows):continue
        n=struct.unpack("<I",rows[0].new)[0]
        cut=a.capacity-n
        if rows[0].new!=rows[1].new or n%4096 or not 256*1024<=cut<=min(a.capacity//8,4*1024*1024) or n<max(sites[2]+2*1024*1024,2*1024*1024):continue
        group=f"runtime-arena-{a.call:x}-{n:x}"
        expected={sites[0]:group+"-size",sites[1]:group+"-end"}
        ids=set(expected.values())
        if any(r.group!=group or r.id!=expected[r.va] or set(r.depends_on)!=ids-{r.id} or r.conflicts_with or x.read_va(r.va,4)!=r.expected for r in rows):continue
        valid=True;break
    if not valid:raise PatchError("Arena capacity and exclusive-end edit group failed independent reconstruction")
    other=tuple(r for r in experiment.recipes if r not in rows)
    if not other:
        if prefixed or experiment.key!="original-mode-memory-optimization":raise PatchError("Unexpected standalone heap experiment identity")
        return experiment
    if not prefixed or not experiment.key[len(HEAP_PREFIX):]:raise PatchError("Combined heap experiment must identify its original HD parent")
    if any(set(r.depends_on)&{v.id for v in rows} for r in other):raise PatchError("HD group must remain independent of heap edits")
    return replace(experiment,key=experiment.key[len(HEAP_PREFIX):],recipes=other)

def has_working_arena(s):
    return any(v.get("outcome")=="works" and "arena_capacity" in v.get("settings",[])
               for v in (s.get("memory_preparation") or {}).get("optimization_trials",[]))

def compose_working_arena(x,res,s,candidates):
    from .reports import plan_hash
    good={v.get("plan_sha256") for v in (s.get("memory_preparation") or {}).get("optimization_trials",[]) if v.get("outcome")=="works"}
    if not good:return []
    from .quality_selection import hypothesis
    quality={"native_mode":0,"native_composite":0,"unclassified":1,"hybrid":2,"enhanced_internal_scaled":3,"scale_factor_experiment":4,"scaled_output":5}
    ordered=sorted(candidates,key=lambda c:(quality.get(hypothesis(c.key,c.recipes),9),0 if c.key=="research-runtime-targets" else 1))
    out=[]
    for memory in arena_trials(x,res,s):
        if plan_hash(memory.recipes) not in good:continue
        for base in ordered[:24]:
            if not base.ready or base.target!=(1280,720):continue
            if any(a.va<b.va+len(b.new) and b.va<a.va+len(a.new) for a in memory.recipes for b in base.recipes):continue
            exp=replace(base,key="research-runtime-heap-"+base.key,title=base.title+" + tested arena reduction",
                        recipes=tuple(base.recipes)+memory.recipes,touched=tuple(base.touched)+memory.touched,
                        evidence=tuple(base.evidence)+("Original-mode arena trial reported working; physical savings not verified.",))
            if not lab.preflight(x,res,exp)[0]:out.append(exp)
            if len(out)>=4:return out
    return out

def verify_reduced_arenas(original,res,patched,recipes,*,stopped=lambda:False):
    """Independently rediscover all edited arena contracts in the output."""
    from .analysis import Analyzer
    before,cut=AC.scan(original,res)
    if cut:raise PatchError("Original arena discovery incomplete")
    groups={}
    for r in recipes:
        if r.category==HEAP_CATEGORY:groups.setdefault(r.group,[]).append(r)
    if not groups:return
    if stopped():raise PatchError("Cancelled")
    checked=Analyzer(patched,symbols=False,learn=False,cancel=stopped).run()
    after,cut=AC.scan(patched,checked)
    if cut:raise PatchError("Reduced arena discovery incomplete")
    for rows in groups.values():
        matched=[]
        for a in before:
            sites=arena_sites(original,res,a)
            if sites and {r.va for r in rows}==set(sites[:2]):matched.append(a)
        if len(matched)!=1 or len(rows)!=2:raise PatchError("Reduced arena source identity differs")
        a=matched[0];cap=struct.unpack("<I",rows[0].new)[0]
        found=[v for v in after if v.call==a.call and (v.base,v.cursor,v.end)==(a.base,a.cursor,a.end) and v.capacity==cap and not v.ambiguous and set(v.checked_bumps)==set(a.checked_bumps)]
        if len(found)!=1:raise PatchError("Reduced arena not independently rediscovered")
