"""Local append-only session timeline and explicitly exported diagnostic bundle.

Never log worker arguments, FTP credentials, firmware contents or executable
bytes. Free-form error text is best-effort scrubbed; review before sharing.
A failed logging operation must not invalidate a safely prepared patch.
"""
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import json, os, re, threading
from .revision import DEVELOPMENT_REVISION

EVENTS="session-events.jsonl"
SCHEMA="xbetune-session-log-v1"
LIMIT=16*1024*1024
MAX_EVENT=128*1024
LOCK=threading.Lock()
_FAILED=set()

def text(value,*,redact_paths=True):
    v=str(value)[:4096]
    # Keep identifiers, error explanations and hex addresses, not local paths
    # or endpoint addresses. This is not a general secret-detection engine.
    v=re.sub(r'(?i)(?:https?|ftp)://[^\s"<>]+',"[URL]",v)
    if redact_paths:
        v=re.sub(r'(?i)(?:[a-z]:[\\/]|\\\\)[^\r\n"<>|]+',"[local path]",v)
        v=re.sub(r'(?<![\w])/(?:[^/\s]+/)+[^\s"<>]+',"[local path]",v)
    v=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b',"[IP]",v)
    v=re.sub(r'(?i)\b(password|passwd|token|secret|authorization|api[_-]?key)\s*[:=]\s*[^\s,;]+',r'\1=[redacted]',v)
    return v[:1200]

def safe(value,depth=0):
    if depth>12:return None
    if value is None or type(value) in (int,bool):return value
    if type(value)==float:return value if abs(value)<1e30 else None
    if isinstance(value,str):return text(value)
    if isinstance(value,(list,tuple)):return [safe(v,depth+1) for v in value[:256]]
    if isinstance(value,dict):
        return {text(k):safe(v,depth+1) for k,v in list(value.items())[:256]
                if isinstance(k,str) and not re.search(r'(?i)(?:password|passwd|credential|secret|token|host|remote_path|backup_local|source_path|firmware_path)',k)}
    return None

def pick(d,keys):
    return {k:safe(d[k]) for k in keys if k in d} if isinstance(d,dict) else {}

def candidate(current):
    c=pick(current,("directory","key","sha256","title","author","media_pending","media_note","disc","game_folder","overlay_status","isolation_target","diagnostic_recovery","heap_recovery_evidence"))
    if not c:return None
    cfg=current.get("configuration") or {}
    c["configuration"]=pick(cfg,("name","sha256","runtime_contract","hardware_defaults","hardware_overrides"))
    d=current.get("deployment") or {}
    c["deployment"]=pick(d,("patched_sha256","files_verified","files_uploaded","incremental","replacement","launch_filename"))
    if current.get("incremental"):c["incremental_output"]=True
    return c

def state(s):
    return {**pick(s,("id","phase","source_sha256","title_id","title","hardware","hardware_confirmed","development_revision","target","message","last_diagnosis","last_qualification_note","overlay_preference","overlay_heartbeat","overlay_remote_when_hidden","baseline_overlay_result","memory_preparation","last_native_overlay_diagnostic","multi_result","details","ui_checklists","native_continuation","previous_native_continuation","headless_diagnostic_prepared","headless_diagnostic_attempted","headless_diagnostic_blocker")),
            "current":candidate(s.get("current")),
            "history_count":len(s.get("history",[])),
            "report_count":len(s.get("reports",[])),
            "last_result":safe((s.get("history") or [None])[-1]),
            "last_diagnostic_result":safe((s.get("qualification_results") or [None])[-1]),
            "pending_overlay":candidate(s.get("qualification_overlay")),
            "overlay_parent":candidate(s.get("overlay_parent"))}

def local_inventory_lines(values):
    """Only scan inventory lines may retain literal paths in the local timeline.

    The scope file already records these strings on disk. Do not extend this
    exception to worker errors, FTP paths, credentials or other event fields.
    """
    if not isinstance(values,(list,tuple)):return []
    return [text(v,redact_paths=False) for v in values[:256] if isinstance(v,str)]

def append(folder,event,**fields):
    if folder is None:return False
    root=Path(folder);key=str(root)
    try:
        row={"utc":datetime.now(timezone.utc).isoformat(),"revision":DEVELOPMENT_REVISION,"event":event,**safe(fields)}
        if event=="workflow_inventory":row["details"]=local_inventory_lines(fields.get("details"))
        raw=(json.dumps(row,ensure_ascii=True,allow_nan=False,separators=(",",":"))+"\n").encode()
        if len(raw)>MAX_EVENT:raise ValueError("Session event exceeds limit")
        p=root/EVENTS
        with LOCK:
            if p.is_symlink() or (p.exists() and p.stat().st_size+len(raw)>LIMIT):raise OSError("Session log is full or unsafe")
            with p.open("ab") as f:
                f.write(raw);f.flush();os.fsync(f.fileno())
        return True
    except (OSError,ValueError,TypeError,OverflowError):
        _FAILED.add(key)
        # A marker is best effort; export also checks current process state.
        try:
            p=root/"session-log-incomplete"
            if not p.is_symlink():p.touch(exist_ok=True)
        except OSError:pass
        return False

def checkpoint(folder,s):
    return append(folder,"session_saved",state=state(s))

def plan(c):
    d=pick(vars(c),("key","stage","kind","title","score"))
    recipes=getattr(c.value,"recipes",())
    d["recipe_count"]=len(recipes)
    d["recipes"]=[{**pick(vars(r),("id","description","category","group","rationale","confidence","va","fp")),
                    "byte_count":len(r.new),"expected_sha256":sha256(r.expected).hexdigest(),"replacement_sha256":sha256(r.new).hexdigest()} for r in recipes[:256]]
    return d

def read_json(path,limit=2*1024*1024):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>limit:return None
    try:
        v=json.loads(path.read_text(encoding="utf-8"))
        return v if isinstance(v,dict) else None
    except (OSError,ValueError,TypeError):return None

def manifest_summary(m):
    return pick(m,("schema","stage","stage_title","source_sha256","patched_sha256","author","source_revision","target_resolution","patch_ids","patch_groups","plan_sha256","option_key","options","quality","evidence_status","testing_overlay","overlay_placement","existing_workspace","diagnostic_control","diagnostic_parent_sha256","diagnostic_mode","estimated_color_savings_bytes","estimated_depth_savings_bytes","surface_provenance","static_surface_dependencies","viewport_ownership","scaling_paths","allocation_inventory","render_dependencies","render_evidence","strategy_signature","isolated_target","parent_bundle_sha256","diagnostic_recovery"))

def journal_summary(j):
    rows=j.get("applied",[]) if isinstance(j,dict) else []
    if not isinstance(rows,list):return None
    def entry(row):
        d=pick(row,("id","va","offset","description","category","fp"))
        for k in ("original","new"):
            v=row.get(k)
            if isinstance(v,str):
                # Hash the journal's textual encoding, not expanded game bytes.
                d[k+"_encoding_sha256"]=sha256(v.encode()).hexdigest()
                if not v.startswith("z:") and len(v)%2==0:d[k+"_byte_count"]=len(v)//2
        return d
    return {"source_sha256":j.get("source_sha256"),"patched_sha256":j.get("patched_sha256"),"edit_count":len(rows),"edits":[entry(v) for v in rows[:512] if isinstance(v,dict)]}

def inventory(folder):
    root=Path(folder);out=[]
    for p in sorted(root.iterdir(),key=lambda p:p.name):
        if len(out)>=256:break
        if p.is_symlink() or not p.is_dir() or not p.name.startswith(("test-","diagnostic-","xbetune-native-overlay-")):continue
        native=read_json(p/"native-overlay-report.json")
        if native:
            out.append({"directory":p.name,"native_diagnostic":safe(native)});continue
        bundle=read_json(p/"bundle.json")
        if bundle:
            members=bundle.get("members",[])
            row={"directory":p.name,"manifest":manifest_summary(bundle),"members":[pick(v,("target_id","path","source_sha256","patched_sha256","status","stage","patch_ids","plan_sha256","author","option_key","reason")) for v in members[:256] if isinstance(v,dict)]}
            obs=read_json(p/"observation.json")
            if obs:row["observation"]=pick(obs,("report_id","outcome","hardware","observation","scope","diagnostic_investigations","diagnostic_warnings"))
            out.append(row);continue
        m=read_json(p/"default.xbe.xbetune-lab.json")
        if m:
            row={"directory":p.name,"manifest":manifest_summary(m)}
            j=read_json(p/"default.xbe.xbetune-patch.json",8*1024*1024)
            if j:row["patch_journal"]=journal_summary(j)
            out.append(row)
    return out

def timeline(folder):
    p=Path(folder)/EVENTS;issues=[];rows=[]
    if p.is_symlink():return rows,["Unsafe timeline path"]
    if not p.exists():return rows,["No recorded events (older session or unavailable log)"]
    try:
        with p.open("rb") as f:
            raw=f.read(LIMIT+1)
        if len(raw)>LIMIT:issues.append("Timeline size limit exceeded");raw=raw[:LIMIT]
        for line in raw.splitlines():
            try:
                if len(line)>MAX_EVENT:raise ValueError()
                row=json.loads(line)
                if not isinstance(row,dict) or not isinstance(row.get("event"),str):raise ValueError()
                rows.append(row)
            except (ValueError,UnicodeError):issues.append("Incomplete or invalid event record")
    except OSError:issues.append("Timeline could not be read")
    if str(Path(folder)) in _FAILED or (Path(folder)/"session-log-incomplete").exists():issues.append("At least one event could not be written")
    return rows,list(dict.fromkeys(issues))

def collect(folder,s,report_dir):
    from . import auto_pipeline as A
    events,issues=timeline(folder)
    # Local UI can show literal scan references; exports retain path redaction.
    events=[{**row,"details":safe(row.get("details",[]))} if row.get("event")=="workflow_inventory" else row for row in events]
    reports=A.session_reports(s,report_dir)
    found={r["report_id"] for r in reports}
    missing=[r for r in s.get("reports",[]) if r not in found]
    if missing:issues.append("Some referenced individual reports were unavailable")
    # Existing structured reports intentionally omit file bytes and local
    # paths; this export is local-only, and still applies best-effort scrub.
    scope=read_json(Path(folder)/"executable-scope.json") or {}
    members=[pick(v,("path","sha256","valid","size_bytes","boot_method","references")) for v in scope.get("members",[])[:256] if isinstance(v,dict)]
    from .executable_state import target_id
    from .reports import hashval
    for member in members:
        if not hashval(member.get("sha256")) or not member.get("path"):continue
        record=read_json(Path(folder)/"executables"/(target_id(member["path"],member["sha256"])+".json")) or {}
        if record.get("source_sha256")==member["sha256"] and record.get("path")==member["path"]:
            member["analysis"]=pick(record.get("analysis"),("analysis_kind","development_revision","executable_role","kernel_import_ordinals","findings","size","video_mode_investigation"))
    return {"executable_scope":{"members":members,"missing_count":len(scope.get("missing_targets",[])),"coverage_complete":scope.get("coverage_complete",False)},"schema":SCHEMA,"exported_utc":datetime.now(timezone.utc).isoformat(),
            "export_revision":DEVELOPMENT_REVISION,"session":state(s),"history":safe(s.get("history",[])),
            "qualification_results":safe(s.get("qualification_results",[])),
            "multi_isolation":safe(s.get("multi_isolation_history") or s.get("multi_isolation")),
            "reports":[safe(r) for r in reports],"missing_report_ids":missing,
            "prepared_attempts":inventory(folder),"timeline":events,"log_warnings":issues,
            "scope":"Local session evidence; not proof of runtime compatibility. Older attempts may lack event details. No XBE file contents included."}

def export(folder,s,report_dir,path):
    from .auto_pipeline import atomic
    path=Path(path)
    if path.suffix.lower()!=".json" or path.is_symlink():raise ValueError("Choose a session log JSON file")
    if path.exists():
        old=read_json(path,64*1024*1024)
        if not old or old.get("schema")!=SCHEMA:raise ValueError("Refusing to replace a non-session-log file")
    data=collect(folder,s,report_dir);atomic(path,data);return data
