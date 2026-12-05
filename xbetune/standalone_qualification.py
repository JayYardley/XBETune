"""Guided, original-resolution, independently qualified overlay export.

No HD plan is generated. Offer the complete drawing candidate first.
Retain exact storage and no-drawing controls for failure isolation.
Results are user observations, not automatic hardware attestation.
"""
import json, shutil, tempfile, struct
from pathlib import Path
from dataclasses import replace
from . import diag_overlay_patcher as D,compact_overlay as C
from .analysis import Analyzer
from .expanded_overlay import prepare as expand,PARENT_NAME,JOURNAL_NAME,load_parent
from .runtime_graphics import checked_session
from .overlay_status import verify_payload
from .patch import PatchError
from .xbe import Xbe
from .auto_pipeline import atomic,digest
from .revision import DEVELOPMENT_REVISION

MANIFEST="overlay-test-session.json"
SCHEMA="xbetune-overlay-qualification-v1"
FINAL="overlay-only.xbe"
SUFFIXES=("",".xbetune-patch.json",".xbetune-overlay-tool.json")
DELAY=120

def prepare(path,root,mode,*,heartbeat=False,helper=None,progress=lambda _:None,stopped=lambda:False):
    path=Path(path);root=Path(root)
    if mode not in ("basic","advanced") or not root.is_dir():raise PatchError("Choose Basic or Advanced and an existing output folder")
    selected=D.read_xbe(path);x=selected
    from .workspace_reuse import verified_parent
    existing=verified_parent(path,selected)
    if existing:x,journal=existing
    info=D.header_review(x,mode)
    # A new RW section is permitted only on this separately qualified path.
    blockers=[v for v in info["blockers"] if not v.startswith("No existing writable non-executable section;")]
    if D.metadata(path,selected):raise PatchError("Choose the uninstrumented input XBE")
    if blockers:raise PatchError("; ".join(blockers))
    if stopped():raise PatchError("Cancelled")
    progress("Recognising original-resolution presentation and Clear…")
    res=Analyzer(x,learn=False,cancel=stopped,progress=lambda stage,fraction:progress(stage)).run()
    if stopped():raise PatchError("Cancelled")
    w,h=D.dimensions(x,res)
    live=C.MODES.index(mode)
    geometry=C.COMPACT_GEOMETRY
    # Reserve a single advanced-capacity payload so controls exercise the
    # same code and layout as the eventual drawing variant.
    progress("Preparing exact 32 KiB workspace and independent hook controls…")
    if existing:
        from .diagnostic_workspace import rebase_analysis
        parent=selected
        placement,recs,budget=C.suggest(parent,rebase_analysis(res,x,parent),origin_x=geometry[0],origin_y=geometry[1],scale=geometry[2],width=w,height=h,mode="advanced",heartbeat=heartbeat,observability=True,live_default=live,draw_after=DELAY)
    else:
        parent,journal,placement,recs,budget=expand(path,x,res,width=w,height=h,mode="advanced",heartbeat=heartbeat,helper=helper,stopped=stopped,observability=True,live_default=live,draw_after=DELAY,geometry=geometry)
    workspace_bytes=len(parent.data)-len(x.data)
    call,cave,state,clear=placement
    review={"call":call,"cave":cave,"state":state,"clear":clear,"width":w,"height":h,"mode":"advanced","scale":geometry[2],"origin_x":geometry[0],"origin_y":geometry[1]}
    trial=checked_session(parent,recs)
    verify_payload(trial.xbe,recs,review,heartbeat=heartbeat,observability=True,live_default=live)
    folder=Path(tempfile.mkdtemp(prefix="xbetune-overlay-only-",dir=root))
    try:
        storage=folder/PARENT_NAME
        storage.write_bytes(parent.data)
        (folder/JOURNAL_NAME).write_text(json.dumps(journal,indent=2),encoding="utf-8")
        load_parent(folder,x,parent.sha256(),workspace_bytes=workspace_bytes)
        controls=[{"file":PARENT_NAME,"kind":"storage","sha256":parent.sha256(),"outcome":"pending"}]
        state_row,code_row=recs[:2]
        if not state_row.id.endswith("-state") or not code_row.id.endswith("-code"):raise PatchError("Unexpected diagnostic payload order")
        hidden=bytearray(state_row.new);off=C.live_offset(*geometry,"advanced",heartbeat)
        if off+12!=len(hidden) or hidden[off:]!=struct.pack("<III",0xffffffff,0xffffffff,0):raise PatchError("Live state differs")
        hidden[off:off+4]=bytes(4)
        hooks=[r for r in recs[2:] if r.id.endswith("-hook") and not r.id.endswith("-alloc-hook")]
        if not 1<=len(hooks)<=16 or len(hooks)!=budget.get("presentation_hook_count"):raise PatchError("Unexpected presentation hook count")
        for i,hook in enumerate(hooks,1):
            if stopped():raise PatchError("Cancelled")
            # No allocator hook in an individual presentation test.
            rows=[replace(state_row,new=bytes(hidden),depends_on=[]),replace(code_row,depends_on=[]),replace(hook,depends_on=[])]
            control=checked_session(parent,rows)
            name=f"hook-only-{i:02d}.xbe"
            (folder/name).write_bytes(control.xbe.data)
            controls.append({"file":name,"kind":"presentation_hook_no_drawing","sha256":control.xbe.sha256(),"outcome":"pending"})
        pending=folder/".pending";pending.mkdir()
        meta={**info,**budget,"blockers":[],"notes":[*info["notes"],"Original resolution; no graphics quality, FPS unlock or HD edits.","Drawing delayed until 120 selected hook entries; this is not GPU readiness proof."],"mode":"advanced","requested_mode":mode,"status":"ready_for_review","source_sha256":parent.sha256(),"expanded_clean_sha256":x.sha256(),"overlay_review":review,"overlay_observability":True,"overlay_heartbeat":heartbeat,"live_default":live,"draw_after":DELAY,"target_resolution":[w,h],"active_backbuffer_verified":False,"workspace_bytes":workspace_bytes}
        if heartbeat:meta["heartbeat_review"]=review
        from .overlay_status import placement_evidence
        meta["placement_evidence"]=placement_evidence(trial.xbe,recs,review)
        final=D.export(storage,pending/FINAL,parent,trial,meta,reviewed=True)
        files={suffix:digest(pending/(FINAL+suffix)) for suffix in SUFFIXES}
        manifest={"schema":SCHEMA,"revision":DEVELOPMENT_REVISION,"title":info["title"],"source_sha256":x.sha256(),"mode":mode,"requested_resolution":[w,h],"workspace_bytes":workspace_bytes,"controls":controls,"final_sha256":final["patched_sha256"],"final_files":files,"placement_evidence":meta["placement_evidence"],"status":"awaiting_control","next_file":PARENT_NAME,"active_backbuffer_verified":False}
        if stopped() or D.read_xbe(path).sha256()!=selected.sha256():raise PatchError("Cancelled or source changed")
        manifest["test_policy"]="overlay_first"
        publish(folder,manifest)
        return view(folder,manifest)
    except Exception:
        shutil.rmtree(folder,ignore_errors=True);raise

def valid_hash(v):
    return isinstance(v,str) and len(v)==64 and all(c in "0123456789abcdef" for c in v)

def read(folder):
    folder=Path(folder);p=folder/MANIFEST
    if p.is_symlink() or not p.is_file() or p.stat().st_size>65536:raise PatchError("Choose an existing guided overlay test folder")
    m=json.loads(p.read_text(encoding="utf-8"));rows=m.get("controls")
    if m.get("schema")!=SCHEMA or not isinstance(rows,list) or not 2<=len(rows)<=17 or m.get("status") not in ("awaiting_control","control_failed","overlay_ready","overlay_tested") or not valid_hash(m.get("source_sha256")) or not valid_hash(m.get("final_sha256")):raise PatchError("Invalid guided overlay session")
    for i,r in enumerate(rows):
        name=PARENT_NAME if i==0 else f"hook-only-{i:02d}.xbe"
        kind="storage" if i==0 else "presentation_hook_no_drawing"
        if not isinstance(r,dict) or r.get("file")!=name or r.get("kind")!=kind or not valid_hash(r.get("sha256")) or r.get("outcome") not in ("pending","works","failed"):raise PatchError("Invalid overlay control identity")
    files=m.get("final_files")
    if not isinstance(files,dict) or set(files)!=set(SUFFIXES) or any(not valid_hash(h) for h in files.values()) or files[""]!=m["final_sha256"]:raise PatchError("Invalid final identity")
    return m

def verify_file(p,expected):
    if p.is_symlink() or not p.is_file() or p.stat().st_size>256*1024*1024 or digest(p)!=expected:raise PatchError("Test file missing or changed: "+p.name)

def view(folder,m):
    return {**m,"folder":str(folder),"next_file":m.get("next_file"),"notes":["Use a separate game copy at its normal resolution. Rename only the currently selected test to default.xbe if necessary. Do not change the original.","The complete overlay is experimental. Non-drawing controls are retained for failure isolation.","Report the actual result. A boot or file verification is not proof of overlay visibility."]}

def current(folder):
    return view(folder,read(folder))

def record(folder,outcome):
    folder=Path(folder);m=read(folder)
    if outcome not in ("works","failed") or m["status"]!="awaiting_control":raise PatchError("No control is awaiting a result")
    rows=m["controls"]
    i=next((i for i,r in enumerate(rows) if r["outcome"]!="works"),None)
    if i is None or rows[i]["outcome"]!="pending" or m.get("next_file")!=rows[i]["file"] or any(r["outcome"]!="pending" for r in rows[i+1:]):raise PatchError("Invalid control sequence")
    for r in rows[:i+1]:verify_file(folder/r["file"],r["sha256"])
    rows[i]["outcome"]=outcome
    if outcome=="failed":
        m.update(status="control_failed",next_file=None,failed_control=rows[i]["file"])
        atomic(folder/MANIFEST,m);return view(folder,m)
    if i+1<len(rows):
        m["next_file"]=rows[i+1]["file"]
        atomic(folder/MANIFEST,m);return view(folder,m)
    if m.get("initial_overlay_outcome")=="failed":
        m.update(status="overlay_tested",next_file=None,final_outcome="failed",isolation_result="storage_and_individual_hooks_booted")
        atomic(folder/MANIFEST,m);return view(folder,m)
    publish(folder,m)
    return view(folder,m)

def publish(folder,m):
    """Publish a separate, statically verified experimental overlay."""
    pending=folder/".pending"
    if pending.is_symlink() or not pending.is_dir():raise PatchError("Missing pending overlay")
    for suffix,h in m["final_files"].items():verify_file(pending/(FINAL+suffix),h)
    made=[]
    try:
        for suffix in SUFFIXES:
            src=pending/(FINAL+suffix);dst=folder/(FINAL+suffix)
            with src.open("rb") as f,dst.open("xb") as out:
                made.append(dst);shutil.copyfileobj(f,out)
            verify_file(dst,m["final_files"][suffix])
        m.update(status="overlay_ready",next_file=FINAL)
        atomic(folder/MANIFEST,m)
    except Exception:
        for p in made:p.unlink(missing_ok=True)
        raise
    return view(folder,m)


def resume(folder):
    """Upgrade an unfinished controls-first session only before a failure."""
    folder=Path(folder);m=read(folder)
    if (m["status"]=="awaiting_control" and m.get("test_policy")!="overlay_first"
        and not m.get("initial_overlay_outcome") and all(r["outcome"]!="failed" for r in m["controls"])):
        for r in m["controls"]:verify_file(folder/r["file"],r["sha256"])
        m["test_policy"]="overlay_first"
        publish(folder,m)
    return view(folder,m)


def record_final(folder,outcome):
    """A user result, not inferred from a successful boot or static bytes."""
    folder=Path(folder);m=read(folder)
    first=m.get("test_policy")=="overlay_first"
    if m["status"]!="overlay_ready" or outcome not in ("visible","missing","failed") or (not first and any(r["outcome"]!="works" for r in m["controls"])):raise PatchError("No final overlay test awaiting a result")
    for suffix,h in m["final_files"].items():verify_file(folder/(FINAL+suffix),h)
    if first and outcome=="failed":
        for r in m["controls"]:verify_file(folder/r["file"],r["sha256"])
        pending=next((r for r in m["controls"] if r["outcome"]!="works"),None)
        if pending:
            m.update(status="awaiting_control",initial_overlay_outcome="failed",next_file=pending["file"],visibility_user_reported="unknown")
            atomic(folder/MANIFEST,m);return view(folder,m)
        m["isolation_result"]="storage_and_individual_hooks_booted"
    m.update(status="overlay_tested",final_outcome=outcome,next_file=None,
             visibility_user_reported=outcome if outcome in ("visible","missing") else "unknown")
    atomic(folder/MANIFEST,m)
    return view(folder,m)
