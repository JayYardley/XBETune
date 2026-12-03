"""Manually approved, evidence-bound, original-mode arena reduction experiment.

Only the exact MmAllocateContiguousMemory (165) immediate-size and matching
LEA extent are changed. Never consumes a saved plan as authorization, adds HD
edits, or feeds these recipes into the automatic patch candidate generator.
Unknown consumers and untested paths remain an expert review responsibility.
"""
import json
import struct
from pathlib import Path
from datetime import datetime,timezone
from hashlib import sha256
from . import arena_capacity,arena_multi,heap_reduction,reports
from .analysis import Analyzer
from .allocation_lifetime import exact_call
from .patch import Recipe,PatchError
from .runtime_graphics import checked_session,u32
from .xbe import Xbe

def _prepare(x,res,descriptor_path,samples,*,reviewed=False,attested=False,**settings):
    if reviewed is not True:
        raise PatchError("Expert review of all known capacity consumers and original-mode test intent is required")
    if res.xbe.sha256()!=x.sha256():
        raise PatchError("Analysis does not match the source executable")
    identity=heap_reduction.source_identity(x,res,descriptor_path)
    plan=heap_reduction.plan(identity,samples,attested=attested,**settings)
    if plan["status"]!="review_only" or plan["nominal_capacity_reduction_bytes"]<=0:
        raise PatchError("No eligible reduction in the recalculated evidence plan")
    arenas,truncated=arena_capacity.scan(x,res)
    if truncated:raise PatchError("Arena scan is incomplete; do not resize from partial discovery")
    matches=[(a,p) for a,p in arena_multi.groups(x,res) if p[0][0]==identity["first_writer"]]
    if len(matches)!=1:raise PatchError("Arena identity is no longer unique")
    a,pairs=matches[0]
    if a not in arenas or a.ambiguous or a.capacity!=plan["capacity_bytes"]:
        raise PatchError("Arena capacity identity mismatch")
    # Limit this first test exporter to the one-argument contiguous allocator.
    # The more complex bounds/alignment/protection ABI is deliberately excluded.
    ins=res.disasm_function(a.call)
    i=next((i for i,v in enumerate(ins) if v[0]==a.call),-1)
    if i<1 or i+4>=len(ins):raise PatchError("Arena initialization no longer decodes")
    seq=ins[i-1:i+5]
    if not arena_capacity.adjacent(seq,res.branch_destinations,allow_first=True) or not exact_call(x,seq[1],165):
        raise PatchError("Requires the exact one-argument contiguous allocator and uninterrupted initialization")
    old=u32(a.capacity);new=u32(plan["proposed_test_capacity_bytes"])
    size_va=seq[0][0];extent_va=seq[4][0]
    if x.read_va(size_va,5)!=b"\x68"+old or x.read_va(extent_va,6)!=b"\x8d\x88"+old:
        raise PatchError("Allocation size or extent bytes no longer match")
    # Check whole instructions (not just the immediate bytes).
    for va,n in ((size_va,5),(extent_va,6)):
        sec=x.section_of_va(va)
        if not sec or not sec.executable or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):
            raise PatchError("Capacity instruction is not file-backed executable code")
    for _,bump in pairs:
        b=res.disasm_function(bump)
        j=next((j for j,v in enumerate(b) if v[0]==bump),-1)
        if j<0 or j+1>=len(b):raise PatchError("Writer size no longer decodes")
        step=arena_capacity.absolute(x.read_va(b[j+1][0],b[j+1][1]),b"\x05")
        if step is None or not 0<step<=plan["proposed_test_capacity_bytes"]:
            raise PatchError("Reduced capacity cannot fit a recognized writer increment")
    key=f"arena-reduction-{a.call:x}"
    recipes=[Recipe(key+"-size","Reduce contiguous backing request",size_va+1,old,new,
                    category="arena reduction experiment",group=key,depends_on=[key+"-end"]),
             Recipe(key+"-end","Reduce matching exclusive-end extent",extent_va+2,old,new,
                    category="arena reduction experiment",group=key,depends_on=[key+"-size"])]
    session=checked_session(x,recipes)
    # Independently rediscover the same arena and all recognized writer sites
    # in the output before writing it. No instrumentation is carried over.
    rerun=Analyzer(session.xbe,symbols=False).run()
    after,limited=arena_capacity.scan(session.xbe,rerun)
    if limited or not any(v.call==a.call and (v.base,v.cursor,v.end)==(a.base,a.cursor,a.end)
                          and v.capacity==plan["proposed_test_capacity_bytes"]
                          and not v.ambiguous and set(v.checked_bumps)==set(a.checked_bumps) for v in after):
        raise PatchError("Reduced output failed independent arena rediscovery")
    return session,recipes,plan

def export(x,res,descriptor_path,samples,output,*,reviewed=False,attested=False,**settings):
    output=Path(output).expanduser().resolve()
    if output.suffix.lower()!=".xbe":raise PatchError("Choose a new .xbe output")
    if x.path:
        source=Path(x.path).expanduser().resolve()
        if output==source:raise PatchError("Original XBE cannot be overwritten")
        if not source.is_file() or sha256(source.read_bytes()).hexdigest()!=x.sha256():
            raise PatchError("Source changed on disk; reopen and rescan")
    sidecars=[Path(str(output)+s) for s in (".xbetune-patch.json",".xbetune-lab.json")]
    if any(p.exists() for p in (output,*sidecars)):raise PatchError("Output or sidecar already exists")
    session,recipes,plan=_prepare(x,res,descriptor_path,samples,reviewed=reviewed,attested=attested,**settings)
    journal=session.journal()
    manifest={"schema":"xbetune-lab-v1","stage":"arena-reduction-only",
              "stage_title":"Experimental arena reduction at original resolution",
              "created_utc":datetime.now(timezone.utc).isoformat(),
              "source_sha256":journal["source_sha256"],"patched_sha256":journal["patched_sha256"],
              "output_filename":output.name,"plan_sha256":reports.plan_hash(recipes),
              "title_id":str(x.identity().get("title_id","")),"target_resolution":[],
              "ram_mb":plan["ram_mib"],"active_mode":"original","quality":"UNVERIFIED","tests":[],
              "patch_ids":[r.id for r in recipes],"heap_reduction_plan":plan,
              "warnings":["Original-mode isolated experiment only. Do not combine with HD yet.",
                          "Unknown capacity consumers or future peaks may cause corruption or crashes.",
                          "Nominal capacity reduction is not measured physical memory recovery."]}
    made=[]
    try:
        with output.open("xb") as f:
            made.append(output);f.write(session.xbe.data)
        for path,value in zip(sidecars,(journal,manifest)):
            with path.open("x",encoding="utf-8") as f:
                made.append(path);json.dump(value,f,indent=2)
    except Exception:
        for p in reversed(made):p.unlink(missing_ok=True)
        raise
    return {"output":str(output),"journal":str(sidecars[0]),"manifest":str(sidecars[1]),
            "sha256":journal["patched_sha256"],"nominal_reduction_bytes":plan["nominal_capacity_reduction_bytes"]}
