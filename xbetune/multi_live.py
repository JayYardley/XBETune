"""Explicit local whole-game diagnostic session.

Match an exact operator-selected deployment root plus relative XBE path.
Only reconstructed heartbeat code can authorize the dedicated sequence
word write. Observations are local, revision-scoped and not compatibility
or GPU attribution claims. Unknown/retained members never get writes.
"""
import json
from pathlib import Path
from uuid import uuid4
from datetime import datetime,timezone
from . import auto_pipeline as A,multi_game as M,patch_config as C
from . import executable_state as E,runtime_config as R
from .runtime_readback import load,capture
from .xbdm_reader import DebugError,validated_console_path
from .reviewed_heartbeat import ReviewedHeartbeat
from .surface_ledger import clean as clean_ledger

MAX_MEMBERS=256
MAX_SAMPLES=1800
MAX_INDEX=4*1024*1024
def read_json(path,limit=MAX_INDEX):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>limit:
        raise DebugError("Missing or oversized local diagnostic record")
    return json.loads(path.read_text(encoding="utf-8"))

def root_path(value):
    # Validate the entire root using an appended known filename; permit a
    # drive root and do not accept a guessed basename or suffix match.
    if not isinstance(value,str):raise DebugError("Exact deployed game root required")
    root=value.rstrip("\\")+"\\"
    validated_console_path(root+"default.xbe",".xbe")
    return root

def update_summary(previous,record):
    """Bounded per-member isolation leads, never a synthetic game outcome.

    Counter maxima are per observed snapshot, not totals across restarts.
    A transition or a same-path relaunch can reset the guest counters.
    """
    identity={k:record[k] for k in ("target_id","relative_xbe","original_sha256","clean_sha256","patched_sha256","ini_sha256","ini_name")}
    if previous is None:
        previous={**identity,"samples":0,"ledger_valid_samples":0,"ledger_fault_samples":0,
                  "max_observed_failed_creations":0,"max_observed_nominal_peak_bytes":None,
                  "execution_confirmed":False,"individual_compatibility":"unverified"}
    if any(previous.get(k)!=v for k,v in identity.items()):raise DebugError("Observation identity differs")
    v=dict(previous);v["samples"]+=1
    ledger=clean_ledger(record.get("surface_ledger"))
    if ledger:
        if ledger["coverage_incomplete"]:v["ledger_fault_samples"]+=1
        else:
            v["ledger_valid_samples"]+=1
            v["max_observed_failed_creations"]=max(v["max_observed_failed_creations"],ledger["failed_creations"])
            peak=ledger["nominal_peak_pixel_bytes"]
            if peak is not None:v["max_observed_nominal_peak_bytes"]=max(v["max_observed_nominal_peak_bytes"] or 0,peak)
    execution=record.get("overlay_execution")
    if isinstance(execution,dict):
        for k in ("hook_entries","draw_attempts","draw_returns"):
            n=execution.get(k)
            if type(n)==int and 0<=n<=0xffffffff:v["max_"+k]=max(v.get("max_"+k,0),n)
        if execution.get("hook_execution_observed") is True:v["execution_confirmed"]=True
    v["latest_sequence"]=record["sequence"]
    v["next_investigation"]=("isolate_surface_dimensions_and_format" if v["max_observed_failed_creations"] else
        "compare_selected_surface_footprint_and_kernel_pages" if v["max_observed_nominal_peak_bytes"] else
        "repeat_stable_observation" if v["ledger_fault_samples"] else "collect_more_evidence")
    v["automatic_patch_authorized"]=False
    return v

class Session:
    def __init__(self,bundle,console_root,*,heartbeat=False,reviewed=False):
        if reviewed is not True:raise DebugError("Explicit local diagnostic session opt-in required")
        self.root=Path(bundle).resolve()
        self.index=self.root/"multi-diagnostics.json"
        self.meta=read_json(self.index)
        self.index_sha=A.digest(self.index)
        if self.meta.get("schema")!="xbetune-multi-diagnostics-v1":raise DebugError("Select a multi-XBE diagnostic export")
        self.bundle_sha=C.hash_value(self.meta["parent_bundle_sha256"])
        rows=self.meta.get("members")
        if not isinstance(rows,list) or not 1<=len(rows)<=MAX_MEMBERS:raise DebugError("Unsupported diagnostic inventory size")
        combined=next((v for v in self.meta.get("controls",[]) if v["control"]=="combined" and (v["status"]=="ready" or v["status"]=="changed_files_ready" and self.meta.get("changed_files_only") is True)),None)
        if not combined:raise DebugError("Combined diagnostic media is not ready")
        self.cfg=self.meta["configuration"]
        self.ini=C.verify(self.root/"combined"/"game",self.cfg)
        self.console_root=root_path(console_root);self.heartbeat=heartbeat
        self.members={};self.cache={};self.last_path=None
        for row in rows:
            rel=row["path"];src=C.hash_value(row["original_sha256"]);clean=C.hash_value(row["clean_sha256"])
            tid=E.target_id(rel,src)
            if tid!=row["target_id"]:raise DebugError("Diagnostic target identity differs")
            remote=validated_console_path(self.console_root+rel.replace("/","\\"),".xbe").casefold()
            if remote in self.members:raise DebugError("Ambiguous deployed path")
            if row["status"] not in ("retained","instrumented"):raise DebugError("Invalid diagnostic member status")
            if row["status"]=="instrumented":
                candidate=C.hash_value(row["controls"]["combined"])
                if A.digest(M.safe(self.root/"combined"/"game",rel))!=candidate:raise DebugError("Combined game member differs")
            elif A.digest(M.safe(self.root/"combined"/"game",rel))!=clean:
                raise DebugError("Retained game member differs")
            self.members[remote]=row
        self.run=uuid4().hex;self.count=0;self.summaries={}
        self.run_dir=self.root/"observations"/self.run
        if self.run_dir.parent.is_symlink():raise DebugError("Linked observations directory")
        self.run_dir.mkdir(parents=True,exist_ok=False)

    def check_local(self):
        if A.digest(self.index)!=self.index_sha or C.verify(self.root/"combined"/"game",self.cfg)!=self.ini:
            raise DebugError("Diagnostic bundle or configuration changed; start a new session")

    def member(self,row,path):
        tid=row["target_id"];rel=row["path"]
        base=self.root/"targets"/tid
        if base.is_symlink() or base.parent.is_symlink() or (base/"combined").is_symlink() or (base/"runtime-only").is_symlink():raise DebugError("Linked target directory")
        mp=base/"combined"/"runtime-probe.json"
        if mp.is_symlink():raise DebugError("Linked runtime manifest")
        m,_,n=load(mp)
        if (n not in (48,52,56) or m["source_sha256"]!=row["clean_sha256"] or m["patched_sha256"]!=row["controls"]["combined"]
            or m["configuration"]["path"]!=rel or m["configuration"]["ini_name"]!=self.cfg["name"]
            or m["ini_sha256"]!=self.cfg["sha256"] or C.verify(mp.parent,self.cfg)!=self.ini):
            raise DebugError("Runtime manifest differs from selected member")
        candidate=M.safe(base/"combined",rel);parent=M.safe(base/"runtime-only",rel)
        hb=None
        if Path(str(candidate)+".xbetune-overlay-tool.json").is_file():
            if A.digest(parent)!=row["controls"]["runtime-only"]:raise DebugError("Heartbeat parent differs")
            hb=ReviewedHeartbeat.from_files(parent,candidate,path,reviewed=True,read_only=True)
        probe=Path(str(candidate)+".xbetune-probe.json")
        if probe.is_symlink() or row.get("ledger") and not probe.is_file():raise DebugError("Missing or linked ledger probe")
        return mp,hb,probe

    def tick(self,monitor,mode_request=None):
        self.check_local()
        path=monitor.running_image();key=path.casefold()
        changed=key!=self.last_path;self.last_path=key
        row=self.members.get(key)
        if row is None or row["status"]!="instrumented":
            return {"schema":"xbetune-multi-live-v1","status":"retained" if row else "unknown_executable",
                    "relative_xbe":row["path"] if row else None,"switched":changed,"guest_connected_verified":False}
        # Reconstruct only on transitions, verify local manifests and code
        # every sample. Never transfer a heartbeat mailbox between titles.
        mp,hb,probe=self.member(row,path) if changed or key not in self.cache else self.cache[key]
        self.cache[key]=(mp,hb,probe)
        m,_,n=load(mp)
        if (n not in (48,52,56) or m["source_sha256"]!=row["clean_sha256"] or m["configuration"]["path"]!=row["path"]
            or m["configuration"]["ini_name"]!=self.cfg["name"] or m["patched_sha256"]!=row["controls"]["combined"]
            or m["ini_sha256"]!=self.cfg["sha256"] or C.verify(mp.parent,self.cfg)!=self.ini):
            raise DebugError("Local member revision changed")
        remote=R.resolve_ini(m["configuration"],path)
        def verify_remote():
            if monitor.running_image().casefold()!=key or monitor.read_xbetune_ini(remote,limit=256*1024)!=self.ini:
                raise DebugError("Running executable or deployed INI differs")
            if monitor.running_image().casefold()!=key:raise DebugError("Executable switched during observation")
        verify_remote()
        if mode_request is not None:
            relative,digest,mode=mode_request
            if self.heartbeat and hb and getattr(hb,"live_mode_va",None) is not None and relative==row["path"] and digest==row["controls"]["combined"]:
                hb.set_overlay_mode(monitor,mode)
        if hb:
            live=hb.refresh(monitor) if self.heartbeat and hb.mailbox is not None else hb.observe(monitor)
        else:
            live={"guest_connected_verified":False}
            runtime=capture(mp,monitor)
            live["runtime"]=runtime["observed_runtime"]
            if probe.is_file():
                from .stage_probe import capture as stage_capture
                from .stage_probe import validate_descriptor
                d,_,_=validate_descriptor(probe)
                if d["patched_sha256"]!=row["controls"]["combined"] or d["source_sha256"]!=row["clean_sha256"]:
                    raise DebugError("Local ledger probe differs")
                live["surface_ledger"]=clean_ledger(stage_capture(probe,monitor))
        verify_remote();self.check_local()
        if self.count>=MAX_SAMPLES:raise DebugError("Diagnostic session sample limit reached")
        self.count+=1
        record={"schema":"xbetune-multi-live-v1","status":"observed","run_id":self.run,"sequence":self.count,
                "utc":datetime.now(timezone.utc).isoformat(),"bundle_sha256":self.bundle_sha,
                "diagnostic_index_sha256":self.index_sha,"target_id":row["target_id"],
                "relative_xbe":row["path"],"original_sha256":row["original_sha256"],
                "clean_sha256":row["clean_sha256"],"patched_sha256":row["controls"]["combined"],
                "ini_sha256":self.cfg["sha256"],"ini_name":self.cfg["name"],
                "remote_ini_verified_before_after":True,"full_running_image_hash_verified":False,
                "individual_compatibility":"unverified","switched":changed,
                "guest_connected_verified":bool(live.get("guest_connected_verified")),
                "surface_ledger":clean_ledger(live.get("surface_ledger")),
                "overlay_telemetry":live.get("overlay_telemetry"),"overlay_execution":live.get("overlay_execution"),"overlay_control":live.get("overlay_control") if self.heartbeat else None,"kernel_memory_context":live.get("kernel_memory_context"),
                "runtime":live.get("runtime")}
        target=self.run_dir/row["target_id"];target.mkdir(exist_ok=True)
        if target.is_symlink():raise DebugError("Linked observation target")
        A.atomic(target/(f"{self.count:06d}.json"),record)
        self.summaries[row["target_id"]]=update_summary(self.summaries.get(row["target_id"]),record)
        A.atomic(self.run_dir/"summary.json",{"schema":"xbetune-multi-live-summary-v1","run_id":self.run,
            "bundle_sha256":self.bundle_sha,"diagnostic_index_sha256":self.index_sha,"members":list(self.summaries.values()),
            "scope":"local_revision_observations_not_individual_compatibility"})
        return record
