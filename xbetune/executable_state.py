"""Session-local, path-and-original-hash scoped executable records.

The records are observations, never authority to apply arbitrary bytes.
Candidate export still goes through the original patch writers.
Combined game results cannot establish individual executable compatibility.
"""
from pathlib import Path
from collections import Counter
from hashlib import sha256
import json
from . import auto_pipeline as A,reports as R,patch_config as C

SCHEMA="xbetune-executable-state-v1"
MAX_RECORD_BYTES=2*1024*1024

def target_id(path,digest):
    if not R.hashval(digest) or not isinstance(path,str) or not path:raise A.PipelineError("Invalid executable identity")
    return sha256((path.replace("\\","/").casefold()+"\0"+digest).encode("utf-8")).hexdigest()

def file(folder,tid):
    if not R.hashval(tid):raise A.PipelineError("Invalid executable record ID")
    root=Path(folder)/"executables"
    if root.is_symlink():raise A.PipelineError("Linked executable state directory")
    root.mkdir(exist_ok=True)
    p=root/(tid+".json")
    if p.is_symlink():raise A.PipelineError("Linked executable record")
    return p

def open_target(folder,s,entry,digest):
    tid=target_id(entry["path"],digest);p=file(folder,tid)
    if p.exists():
        if p.stat().st_size>MAX_RECORD_BYTES:raise A.PipelineError("Executable record too large")
        r=json.loads(p.read_text(encoding="utf-8"))
        if r.get("schema")!=SCHEMA or r.get("target_id")!=tid or r.get("source_sha256")!=digest or r.get("path")!=entry["path"] or r.get("hardware")!=s["hardware"]:raise A.PipelineError("Executable record identity changed")
    else:
        r={"schema":SCHEMA,"target_id":tid,"path":entry["path"],"source_sha256":digest,"hardware":dict(s["hardware"]),"valid":entry["valid"],"analysis":{},"planning":[],"candidates":[],"observations":[]}
    r["ini_section"]=C.section(entry["path"],digest)
    r["references"]=entry["references"]
    save(folder,r)
    return r

def save(folder,r):
    p=file(folder,r["target_id"])
    if len(json.dumps(r,ensure_ascii=True).encode("utf-8"))>MAX_RECORD_BYTES:raise A.PipelineError("Executable record exceeds safety limit")
    A.atomic(p,r)

def inventory(folder,s,entries):
    """Prevent a changed alternate executable inheriting prior session evidence."""
    ids={e["path"]:target_id(e["path"],e["sha256"]) for e in entries if R.hashval(e.get("sha256"))}
    p=Path(folder)/"executable-identities.json"
    if p.is_symlink():raise A.PipelineError("Linked executable identity index")
    if p.exists():
        if p.stat().st_size>2*1024*1024:raise A.PipelineError("Executable identity index too large")
        old=json.loads(p.read_text(encoding="utf-8"))
        if old.get("session")!=s["id"] or old.get("targets")!=ids:raise A.PipelineError("Game executable inventory changed. Start a new session with the updated game.")
    else:A.atomic(p,{"session":s["id"],"targets":ids})
    return ids

def describe(x,res):
    # Bounded, local structural analysis, not executable bytes or decompiled code.
    identity=x.identity()
    summary={k:identity[k] for k in ("size","size_of_image","build_type","entry_point","title_id","title_name","region","libs","sections")}
    summary["kernel_import_ordinals"]=sorted(set(x.kernel_imports.values()))
    summary["findings"]=dict(Counter(f.category for f in res.findings)) if res is not None else {}
    summary["analysis_kind"]="independent_scan" if res is not None else "header_and_catalog"
    if res is not None:
        # Retain each bounded, independently recognised lead and its location.
        from .game_scope import role_evidence
        summary["executable_role"]=role_evidence(x,res)
        from .video_table import report as mode_report
        summary["video_mode_investigation"]=mode_report(res,{})
        from .cpu_compat import frequency_helpers
        summary["frequency_helpers"]=frequency_helpers(x,res)
        summary["symbol_checkpoint"]=dict(getattr(res,"stats",{}).get("symbol_checkpoint",{"status":"unknown","symbols":0}))
        ws=getattr(res,"stats",{}).get("widescreen_analysis")
        if isinstance(ws,dict):summary["widescreen_analysis"]={k:ws[k] for k in ("schema","linked_matrices","ratio_flows","computed_ratio_leads","computed_camera","coordinate_offsets","viewport_layouts","float_layout_records","framing_leads","truncated","runtime_verified") if k in ws}
        from .static_surface_dependencies import scan as surface_dependencies
        if getattr(res,"xbe",None) is not None and res.xbe.sha256()==x.sha256():
            dep=surface_dependencies(x,res)
            summary["static_surface_dependencies"]={k:dep[k] for k in ("schema","counts","truncated","resize_authorized")}
            groups=dep.get("dependency_groups",{})
            summary["static_surface_dependencies"]["group_summary"]={k:groups[k] for k in ("group_count","linked_group_count","truncated","resize_authorized") if k in groups}
            summary["static_surface_dependencies"]["groups"]=[
                {k:g[k] for k in ("origins","paired_bindings","nominal_creation_site_sum_bytes",
                    "arithmetic_alternatives","blockers","resize_authorized")} for g in groups.get("groups",[])[:16]]
            summary["static_surface_dependencies"]["leads"]=[
                {k:r[k] for k in ("creation_call_va","dimensions","format","nominal_pixel_bytes",
                    "observed_color_binding","observed_depth_binding","whole_surface_copy","viewport_dependency",
                    "external_slot_reference_count","blockers","resize_authorized")} for r in dep["rows"][:32]]
        from .texture_composite_paths import scan as composite_scan
        if getattr(res,"xbe",None) is not None and res.xbe.sha256()==x.sha256():
            composite=composite_scan(x,res)
            summary["texture_composite_paths"]={k:composite[k] for k in ("counts","truncated","resize_authorized")}
            summary["texture_composite_paths"]["leads"]=composite["rows"][:32]
            from .output_strategies import inventory as output_inventory
            strategy=output_inventory(x,res)
            strategy["explicit_backbuffer_draw_leads"]=strategy["explicit_backbuffer_draw_leads"][:32]
            summary["output_strategies"]=strategy
        summary["leads"]=[{"category":f.category,"title":str(getattr(f,"title",f.category))[:160],"va":getattr(f,"va",None)} for f in list(res.findings)[:512]]
    return summary

def append_unique(rows,value,field):
    old=next((v for v in rows if v.get(field)==value[field]),None)
    if old is not None:
        if old!=value:raise A.PipelineError("Conflicting executable observation or candidate")
        return
    if len(rows)>=512:raise A.PipelineError("Executable record history limit reached")
    rows.append(value)

def note_candidate(folder,r,meta,key):
    value={"candidate_id":meta["patched_sha256"],"key":key,"stage":meta.get("stage",""),"author":meta.get("author","XBETune"),"source_sha256":meta["source_sha256"],"patched_sha256":meta["patched_sha256"],"target_resolution":meta.get("target_resolution",[]),"patch_ids":meta.get("patch_ids",[])[:128],"plan_sha256":meta.get("plan_sha256"),"option_key":meta.get("option_key","")}
    if value["source_sha256"]!=r["source_sha256"] or not R.hashval(value["patched_sha256"]) or value["patched_sha256"]==value["source_sha256"]:raise A.PipelineError("Candidate source identity differs")
    config=C.binding(r["path"],meta)
    bindings=r.setdefault("candidate_configurations",{})
    old=bindings.get(value["candidate_id"])
    if old is not None and old!=config:raise A.PipelineError("Conflicting candidate configuration")
    append_unique(r["candidates"],value,"candidate_id")
    bindings[value["candidate_id"]]=config
    save(folder,r)

def note_debug_coverage(folder,r,meta,ini_name):
    from .debug_coverage import coverage
    value=coverage(r["path"],meta,ini_name,r.get("runtime_preflight"))
    entries=r.setdefault("candidate_debug_coverage",{})
    old=entries.get(meta["patched_sha256"])
    if old is not None and old!=value:raise A.PipelineError("Conflicting diagnostic coverage")
    entries[meta["patched_sha256"]]=value
    save(folder,r)
    return value

def observe(folder,s,manifest,report):
    """Bind exact bundle context to every member, including unchanged files."""
    for row in manifest["members"]:
        tid=row.get("target_id")
        if not tid:continue # legacy bundle, no individual provenance
        p=file(folder,tid)
        if not p.is_file() or p.stat().st_size>MAX_RECORD_BYTES:raise A.PipelineError("Executable record missing")
        r=json.loads(p.read_text(encoding="utf-8"))
        if r.get("target_id")!=tid or tid!=target_id(row["path"],row["source_sha256"]) or r.get("source_sha256")!=row["source_sha256"] or r.get("hardware")!=s["hardware"]:raise A.PipelineError("Executable observation identity differs")
        if row["status"]=="patched" and not any(c["patched_sha256"]==row["patched_sha256"] for c in r["candidates"]):raise A.PipelineError("Candidate provenance missing")
        scope="isolated_change_game_observation" if manifest.get("isolated_target")==tid else "combined_game_observation"
        value={"report_id":report["report_id"],"bundle_sha256":s["current"]["sha256"],"patched_sha256":row["patched_sha256"],"role":row["status"],"scope":scope,"game_outcome":report["outcome"],"execution_confirmed":False,"individual_compatibility":"unverified"}
        append_unique(r["observations"],value,"report_id");save(folder,r)

def note_single(folder,s,m,report):
    """Attach regular single-XBE reports where the identity record exists."""
    index=Path(folder)/"executable-identities.json"
    if not index.is_file():return
    data=json.loads(index.read_text(encoding="utf-8"))
    if data.get("session")!=s["id"] or len(data.get("targets",{}))!=1:return
    path,tid=next(iter(data["targets"].items()))
    p=file(folder,tid)
    if not p.is_file():return
    r=json.loads(p.read_text(encoding="utf-8"))
    if r.get("source_sha256")!=m["source_sha256"] or r.get("hardware")!=s["hardware"] or tid!=target_id(path,m["source_sha256"]):raise A.PipelineError("Single executable observation identity differs")
    if not any(v["patched_sha256"]==m["patched_sha256"] for v in r["candidates"]):return
    value={"report_id":report["report_id"],"bundle_sha256":None,"patched_sha256":m["patched_sha256"],"role":"patched","scope":"single_executable_game_observation","game_outcome":report["outcome"],"execution_confirmed":False,"individual_compatibility":"unverified"}
    append_unique(r["observations"],value,"report_id");save(folder,r)
