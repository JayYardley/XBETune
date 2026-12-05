"""Opt-in separate overlay copy of a prepared uninstrumented test.

Never modify the pending clean candidate. No implicit instrumentation,
no overlay result in normal patch history, no extra framebuffer. Existing
padding preferred; expanded storage is an isolated reviewed control.
"""
import copy,json,tempfile,shutil,hashlib
from pathlib import Path
from . import auto_pipeline as A,reports as R,compact_overlay as C
from .analysis import Analyzer
from .runtime_graphics import checked_session
from .patch import PatchError,Recipe
from .xbe import Xbe

STAGE="testing-overlay-control"

from . import patch_config as PC

def configuration_for(parent_dir,parent_current,parent_meta,overlay_meta):
    """Derive a separately sealed static config; preserve declared hardware.

    A runtime-enabled configuration must not be silently rewritten by an
    overlay control. Only canonical static parent configurations qualify.
    """
    previous=parent_current.get("configuration")
    path=parent_current.get("configuration_path")
    if previous is None:return None,None,None
    row=PC.single_row(path,parent_meta)
    PC.verify(parent_dir,previous,[row])
    version=previous.get("runtime_contract")
    kwargs={}
    if version==2:
        kwargs=dict(hardware_defaults=previous["hardware_defaults"],hardware_overrides=previous.get("hardware_overrides",{}))
    # Keep parent static technique identities plus the separate overlay ID.
    overlay_meta["patch_ids"]=list(dict.fromkeys([*(row["configuration"]["patch_ids"] if row["status"]=="patched" else []),overlay_meta["stage"]]))
    if len(overlay_meta["patch_ids"])>128:raise PatchError("Overlay exceeds report patch-ID budget")
    data=PC.render([PC.single_row(path,overlay_meta)],previous["name"] if version in (1,2) else None,**kwargs)
    return {**previous,"sha256":hashlib.sha256(data).hexdigest()},path,data

def eligible(s):
    c=s.get("current") or {}
    return (s.get("phase")=="test" and A.confirmed_baseline(s) and not s.get("overlay_parent")
        and not c.get("media_pending") and str(c.get("key","")).startswith(("hd:","plan:","overlay-original:")))

def clean(v):
    if not isinstance(v,dict) or v.get("mode") not in C.LIMITS or not R.hashval(v.get("parent_sha256")):return None
    mode=v["mode"];a,b=C.LIMITS[mode]
    if type(v.get("code_bytes"))!=int or not 0<v["code_bytes"]<=a or type(v.get("state_bytes"))!=int or not 0<v["state_bytes"]<=b or type(v.get("clear_calls_per_present"))!=int or v.get("clear_calls_per_present")!=(2 if v.get("heartbeat") is True else 1):return None
    try:C.check_budget(mode,v["code_bytes"],v["state_bytes"])
    except PatchError:return None
    if "heartbeat" in v and v["heartbeat"] is not True:return None
    if "startup_mode" in v and (mode!="advanced" or type(v["startup_mode"])!=int or v["startup_mode"] not in (0,1,2)):return None
    result={k:v[k] for k in ("mode","parent_sha256","code_bytes","state_bytes","clear_calls_per_present")}
    if v.get("heartbeat") is True:result["heartbeat"]=True
    if "startup_mode" in v:result["startup_mode"]=v["startup_mode"]
    if "draw_after_hook_entries" in v:
        if type(v["draw_after_hook_entries"])!=int or not 1<=v["draw_after_hook_entries"]<=600 or "startup_mode" not in v:return None
        result["draw_after_hook_entries"]=v["draw_after_hook_entries"]
    if "dimension_source" in v:
        if v["dimension_source"] not in ("linked_static_request","exact_ltcg_request_replay"):return None
        result["dimension_source"]=v["dimension_source"]
    if "presentation_hook_count" in v:
        if type(v["presentation_hook_count"])!=int or not 1<=v["presentation_hook_count"]<=16:return None
        result["presentation_hook_count"]=v["presentation_hook_count"]
    if "workspace_bytes" in v:
        if type(v["workspace_bytes"])!=int or v["workspace_bytes"]!=32768:return None
        result["workspace_bytes"]=32768
    if "tracked_allocation_sites" in v or "framebuffer_estimate_mib" in v:
        sites=v.get("tracked_allocation_sites");estimate=v.get("framebuffer_estimate_mib")
        if type(sites)!=int or sites not in (0,1) or (estimate is not None and (type(estimate)!=int or not 0<=estimate<=999)) or mode=="basic" and (sites or estimate is not None):return None
        result.update(tracked_allocation_sites=sites,framebuffer_estimate_mib=estimate)
    return result

class LinkedTargetUnavailable(PatchError):
    """No conventional linked pair; other independent evidence may qualify."""

def target(res,manifest):
    from .research_patch import _checked_immediate
    sizes=set()
    for f in res.findings:
        if f.category!="resolution_setup" or not f.data.get("linked"):continue
        sites=f.data.get("sites",())
        rows=[s for s in sites if s.get("role") in ("width","height") and _checked_immediate(res.xbe,s)]
        if len(rows)==2 and {s["role"] for s in rows}=={"width","height"}:
            values={s["role"]:s["imm"] for s in rows};sizes.add((values["width"],values["height"]))
    if not sizes:raise LinkedTargetUnavailable("No conventional linked backbuffer request; LTCG or dynamic graphics setup may require other evidence.")
    if len(sizes)!=1:raise PatchError("Conflicting linked backbuffer requests; active surface dimensions unresolved")
    w,h=next(iter(sizes))
    if [w,h]!=manifest.get("target_resolution") or (w,h) not in ((640,480),(720,480),(1280,720)):raise PatchError("Backbuffer and test target differ; keep the clean test")
    return w,h

def prepare(folder,s,packer="",converter="",mode="none",heartbeat=False,*,reviewed=False,helper=None,progress=lambda t:None,stopped=lambda:False,start_hidden=False,analysis_cache=None):
    if mode=="none" and not start_hidden:return s,None
    if mode not in C.MODES or reviewed is not True or not eligible(s):raise PatchError("Overlay requires a prepared clean test and explicit review")
    folder=Path(folder).resolve();parent,meta=A.current_manifest(folder,s);A.validate_test_media(folder,s)
    x=Xbe.load(str(parent))
    progress("Finding compatible presentation, Clear, and diagnostic storage…")
    from .session_analysis import reuse_or_scan
    res=reuse_or_scan(x,analysis_cache,lambda:Analyzer(x,learn=False,cancel=stopped,progress=lambda stage,fraction:progress("Overlay analysis: "+stage+" "+str(int(fraction*100))+"%")).run(),progress,stopped)
    dimension_source="linked_static_request"
    try:
        if meta.get("stage")=="diagnostic-original-parent":
            from .diag_overlay_patcher import dimensions
            w,h=dimensions(x,res)
            from .ltcg_display import SHA
            if x.sha256()==SHA:dimension_source="exact_ltcg_request_replay"
        else:w,h=target(res,meta)
    except LinkedTargetUnavailable:
        from .ltcg_display import SHA,PREFIX,reviewed_request
        if s.get("source_sha256")!=SHA or not str(meta.get("stage","")).startswith(PREFIX):raise
        progress("Checking exact LTCG device-request replay against the original executable…")
        with A.source_game(s["source"],packer,converter) as (source,_):
            A.checked_source(s,source);request=reviewed_request(source,x,meta)
        if not request:raise PatchError("LTCG backbuffer request replay failed; clean test preserved")
        w,h=request;dimension_source="exact_ltcg_request_replay"
        progress("Both device creation requests verified at the requested dimensions; actual active surface remains unmeasured.")
    requested_mode=mode;live_default=C.MODES.index(mode)
    draw_after=120 if s.get("qualification_return") else 0
    mode="advanced" # reserve both display modes in the same XBE
    geometry=C.COMPACT_GEOMETRY
    overlay_base=x;workspace_journal=None
    # The geometry is a small top-left strip; use only the existing
    # conventional ABI adapter. A replayed mode request does not authorize
    # register-specialized Clear, unverified presentation, or GPU state.
    progress("Checking presentation and Clear ABI independently of device-request dimensions…")
    from .expanded_overlay import prepare as expanded
    from .xploder_adapter import configured_helper
    from .workspace_reuse import reservation
    existing=reservation(x)
    workspace_failure=None
    allocator=None
    if existing is None:
        try:allocator=configured_helper(helper)
        except PatchError as exc:workspace_failure=str(exc)
    if allocator is not None:
        progress("Allocating standard 32 KiB diagnostic workspace…")
        try:
            overlay_base,workspace_journal,placement,recs,budget=expanded(parent,x,res,width=w,height=h,mode=mode,heartbeat=heartbeat,helper=allocator,stopped=stopped,observability=True,live_default=live_default,draw_after=draw_after,geometry=geometry)
        except PatchError as exc:workspace_failure=str(exc)
    if workspace_journal is None:
        if stopped():raise PatchError("Cancelled")
        progress("Reusing the exact empty reserved code/data sections…" if existing else "Standard workspace unavailable; checking legacy verified padding fallback…")
        try:placement,recs,budget=C.suggest(x,res,origin_x=geometry[0],origin_y=geometry[1],scale=geometry[2],width=w,height=h,mode=mode,observability=True,live_default=live_default,draw_after=draw_after,**({"heartbeat":True} if heartbeat else {}))
        except PatchError as exc:
            if workspace_failure:raise PatchError("Workspace: "+str(workspace_failure)+"; padding fallback: "+str(exc)) from exc
            raise
    local_review=None
    if len(placement)==4:
        call,cave,state,clear=placement
        local_review={"call":call,"cave":cave,"state":state,"clear":clear,"width":w,"height":h,
                      "mode":mode,"scale":geometry[2],"origin_x":geometry[0],"origin_y":geometry[1]}
    from .xploder_adapter import shared_plan
    shared_plan([("overlay-code","code",budget["code_bytes"]),("overlay-state","data",budget["state_bytes"])])
    trial=checked_session(overlay_base,recs)
    if local_review:
        from .overlay_status import verify_payload
        verify_payload(trial.xbe,recs,local_review,heartbeat=heartbeat,observability=True,live_default=live_default)
    info=clean({"mode":mode,"parent_sha256":x.sha256(),**budget,"dimension_source":dimension_source,**({"startup_mode":live_default} if local_review else {}),**({"heartbeat":True} if heartbeat else {}),**({"workspace_bytes":32768} if workspace_journal else {}),**({"draw_after_hook_entries":draw_after} if draw_after else {})})
    if not info or stopped():raise PatchError("Overlay budget or preparation invalid")
    # Local verification descriptor uses only bounded equal-length changes.
    edits=[{"va":r.va,"expected":r.expected.hex(),"new":r.new.hex(),"id":r.id} for r in recs]
    with A.source_game(s["source"],packer,converter) as (source,media):
        A.checked_source(s,source)
        directory=Path(tempfile.mkdtemp(prefix="test-overlay-",dir=folder));out=directory/"default.xbe"
        overlay={"schema":"xbetune-lab-v1","stage":STAGE,"stage_title":requested_mode.title()+" testing overlay (live switchable)",
            "source_sha256":s["source_sha256"],"patched_sha256":trial.xbe.sha256(),"target_resolution":meta["target_resolution"],
            "output_filename":"default.xbe","quality":"UNVERIFIED","patch_ids":[],"testing_overlay":info,"tests":[],
            "patch_groups":[*meta.get("patch_groups",[]),{"category":"diagnostics"}],
            "options":[*meta.get("options",[])[:13],"overlay-"+requested_mode,*(["heartbeat"] if heartbeat else [])],
            "plan_sha256":R.plan_hash(recs)}
        if local_review:
            from .overlay_status import placement_evidence
            overlay["overlay_placement"]=placement_evidence(trial.xbe,recs,local_review)
            if existing:overlay["existing_workspace"]=budget.get("existing_workspace")
        try:
            configuration,config_path,config_data=configuration_for(parent.parent,s["current"],meta,overlay)
            if configuration:
                if PC.choose_name(media)!=configuration["name"]:raise PatchError("Original game configuration filename changed")
                with (directory/configuration["name"]).open("xb") as f:f.write(config_data)
                PC.verify(directory,configuration,[PC.single_row(config_path,overlay)])
            if workspace_journal:
                from .expanded_overlay import PARENT_NAME,JOURNAL_NAME,load_parent
                (directory/PARENT_NAME).write_bytes(overlay_base.data)
                (directory/JOURNAL_NAME).write_text(json.dumps(workspace_journal,indent=2),encoding="utf-8")
                overlay["expanded_parent_sha256"]=overlay_base.sha256()
                load_parent(directory,x,overlay_base.sha256())
            with out.open("xb") as f:f.write(trial.xbe.data)
            for suffix,data in ((".xbetune-patch.json",trial.journal()),(".xbetune-lab.json",overlay),(".xbetune-overlay.json",edits)):
                with Path(str(out)+suffix).open("x",encoding="utf-8") as f:json.dump(data,f,indent=2)
            if local_review:
                # Local-only reconstruction descriptor. No retail addresses in reports.
                from .diag_overlay_patcher import SCHEMA
                hb={"schema":SCHEMA,"source_sha256":overlay_base.sha256(),"patched_sha256":trial.xbe.sha256(),
                    **({"expanded_clean_sha256":x.sha256()} if workspace_journal else {}),
                    "overlay_review":local_review,"dimension_source":dimension_source,"active_backbuffer_verified":False,"overlay_observability":True,"overlay_heartbeat":heartbeat,"live_default":live_default,"draw_after":draw_after,
                    **({"heartbeat_review":local_review,"heartbeat_reviewed":True} if heartbeat else {}),"mode":mode}
                with Path(str(out)+".xbetune-overlay-tool.json").open("x",encoding="utf-8") as f:json.dump(hb,f,indent=2)
            if A.digest(out)!=overlay["patched_sha256"] or stopped():raise PatchError("Overlay export changed or cancelled")
        except Exception:
            shutil.rmtree(directory);raise
        s["overlay_parent"]=copy.deepcopy(s["current"])
        s["current"]={"directory":directory.name,"key":"overlay:"+trial.xbe.sha256(),"sha256":trial.xbe.sha256(),"title":overlay["stage_title"],"author":"XBETune",
            "disc":"","media_pending":bool(media),"media_note":"Separate instrumented copy. The clean patch remains ready for testing."}
        if local_review:
            from .overlay_status import installed
            s["current"]["overlay_status"]=installed(requested_mode,trial.xbe.sha256(),heartbeat)
            s["current"]["overlay_status"]["live_mode_control"]=True
            s["current"]["overlay_status"]["dimension_source"]=dimension_source
            s["current"]["overlay_status"]["storage_backend"]="shared_workspace" if workspace_journal else "existing_workspace" if existing else "legacy_padding"
            from .sdk_profile import profile,label
            s["current"]["overlay_status"]["sdk_profile"]=label(profile(x))
        if workspace_journal:s["current"]["media_note"]+=" Includes a separate storage-only control if failure isolation is needed; expansion is not guest verified."
        if configuration:s["current"].update(configuration=configuration,configuration_path=config_path)
        # Seal pending status in the same save as the drawing variant.
        if s.get("qualification_return"):s.pop("qualification_ready",None)
        A.save(folder,s)
        if media or (s.get("incremental_output") is True and s["hardware"].get("environment")=="original_xbox"):A.prepare_media(folder,s,media,out,overlay,packer,progress,stopped)
    return s,res

def verify(folder,s,path,m):
    info=clean(m.get("testing_overlay"));p=s.get("overlay_parent")
    if not info or not isinstance(p,dict) or not str(p.get("key","")).startswith(("hd:","plan:","overlay-original:")) or p.get("sha256")!=info["parent_sha256"] or s["current"]["key"]!="overlay:"+m["patched_sha256"]:raise PatchError("Invalid overlay parent identity")
    parent_s={**s,"current":p};parent,meta=A.current_manifest(folder,parent_s);A.validate_test_media(folder,parent_s)
    if meta.get("stage")==STAGE or meta.get("target_resolution")!=m.get("target_resolution"):raise PatchError("Overlay parent target differs")
    if p.get("configuration"):
        expected,config_path,_=configuration_for(parent.parent,p,meta,dict(m))
        if s["current"].get("configuration")!=expected or s["current"].get("configuration_path")!=config_path:raise PatchError("Overlay configuration differs from clean parent")
    desc=Path(str(path)+".xbetune-overlay.json")
    if desc.is_symlink() or desc.stat().st_size>131072:raise PatchError("Invalid overlay descriptor")
    rows=json.loads(desc.read_text(encoding="utf-8"));x=Xbe.load(str(parent))
    if info.get("workspace_bytes"):
        from .expanded_overlay import load_parent
        x=load_parent(path.parent,x,m.get("expanded_parent_sha256"))
    elif "expanded_parent_sha256" in m:raise PatchError("Unexpected expanded overlay parent")
    tracked=info.get("tracked_allocation_sites",0);hooks=info.get("presentation_hook_count",1)
    if not isinstance(rows,list) or len(rows)!=2+hooks+tracked:raise PatchError("Invalid overlay edit count")
    recs=[]
    sizes=(info["state_bytes"],info["code_bytes"])+(5,)*hooks+((6,) if tracked else ())
    suffixes=("-state","-code")+("-hook",)*hooks+(("-alloc-hook",) if tracked else ())
    for row,size,suffix in zip(rows,sizes,suffixes):
        if not isinstance(row,dict) or not isinstance(row.get("id"),str) or not row["id"].endswith(suffix) or type(row.get("va"))!=int:raise PatchError("Invalid overlay edit identity")
        try:a,b=bytes.fromhex(row["expected"]),bytes.fromhex(row["new"])
        except (KeyError,TypeError,ValueError):raise PatchError("Invalid overlay bytes")
        if len(a)!=size or len(b)!=size or x.read_va(row["va"],size)!=a:raise PatchError("Overlay edit extent differs")
        recs.append(Recipe(row["id"],"Verified overlay replay",row["va"],a,b,category="diagnostics"))
    if "presentation_hook_count" in info:
        import struct
        cave=recs[1].va;seen=set()
        for r in recs[2:2+hooks]:
            if r.va in seen or r.id.endswith("-alloc-hook") or r.new[:1]!=b"\xe8" or r.va+5+struct.unpack_from("<i",r.new,1)[0]!=cave:raise PatchError("Overlay presentation hook differs")
            seen.add(r.va)
    if checked_session(x,recs).xbe.sha256()!=m["patched_sha256"]:raise PatchError("Overlay replay differs")
    return info

def restore_clean(folder,s):
    parent=s.get("overlay_parent")
    if not parent or not str((s.get("current") or {}).get("key","")).startswith("overlay:"):raise PatchError("No pending overlay copy")
    parent_s={**s,"current":parent};A.current_manifest(folder,parent_s);A.validate_test_media(folder,parent_s)
    s["current"]=s.pop("overlay_parent")
    if s.get("qualification_return"):
        from .qualification import finish
        finish(folder,s,"Separate diagnostic test finished. The clean patch result is preserved.")
    else:A.save(folder,s)
    return s

def record(folder,s,report_dir,m,outcome,obs):
    r=R.manifest_report(m,obs,s["hardware"],{"title_id":s["title_id"]})
    current=s["current"]
    from .overlay_status import for_report
    status=for_report(current,m,obs)
    if status:r["overlay_status"]=status
    if current.get("configuration"):
        PC.verify(Path(folder)/current["directory"],current["configuration"])
        R.bind_configuration(r,current["configuration"],current["configuration_path"])
    r["report_id"]=R.sha256((s["id"]+":overlay:"+m["patched_sha256"]+(":"+current["configuration"]["sha256"] if current.get("configuration") else "")).encode()).hexdigest()[:32]
    dest=Path(report_dir)/(r["report_id"]+".json")
    if dest.exists():
        if dest.stat().st_size>65536:raise PatchError("Oversized overlay report")
        old=json.loads(dest.read_text(encoding="utf-8"))
        if not R.valid(old) or any(old.get(k)!=r.get(k) for k in ("stage","source_sha256","patched_sha256","hardware","outcome","testing_overlay","configuration_identity","overlay_status")):raise PatchError("Conflicting overlay result")
        r=old
    else:R.store(report_dir,r)
    if r["report_id"] not in s["reports"]:s["reports"].append(r["report_id"])
    if s.get("qualification_return"):
        s.setdefault("qualification_results",[]).append({"stage":STAGE,"sha256":m["patched_sha256"],"parent_sha256":m["testing_overlay"]["parent_sha256"],"outcome":outcome,"visibility":obs.get("overlay_visibility","unknown"),"report_id":r["report_id"]})
    q=s.get("qualification_return")
    # Missing overlay with otherwise working gameplay is a visibility issue,
    # not evidence of loader failure. Preserve that observation instead of
    # making the user prove that an empty workspace can boot.
    if (q and q.get("test_policy")=="overlay_first" and not q.get("isolation_started")
        and obs.get("overlay_visibility")!="missing" and outcome in ("black_screen","freeze","crash")):
        q["isolation_started"]=True
        s.pop("qualification_ready",None)
        s["message"]="Complete overlay failed. Automatically isolating storage and presentation hooks."
        A.save(folder,s)
    else:restore_clean(folder,s)
    return r
