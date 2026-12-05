"""Independent per-XBE diagnostic composition over a sealed whole-game candidate.

The active multi-game patch is the clean reference. All present members are
considered, unsupported members are retained verbatim, and absent references
do not stop preparation. Four coordinated controls share no guest memory:
each instrumented XBE has its own maximum 32 KiB reservation.
"""
import hashlib,io,json,shutil,tempfile
from pathlib import Path
from . import auto_pipeline as A,multi_game as M,patch_config as C
from . import hardware_config as H,executable_state as E
from . import shared_diagnostics as S
from .patch import PatchError
from .runtime_readback import load
from .game_coverage import _safe_tree
from .media_dependencies import require_copy

STAGES=("clean","storage-only","runtime-only","combined")
KEYS=("source_sha256","storage_sha256","runtime_only_sha256","patched_sha256")

def merge_ini(records):
    """Merge only exact scoped standard-runtime sections, no inherited defaults."""
    p=C.parser();p.optionxform=str
    for data,d in records:
        q=C.parser();q.optionxform=str
        q.read_string(data.decode("ascii"))
        key=d["section"]
        if q.defaults() or q.sections()!=[key] or key in p:
            raise PatchError("Duplicate or unexpected runtime INI section")
        values=H.read_values(data,key)
        consumer=q[key].get("runtime_consumer")
        if consumer not in ("standard_debug_stream_v2","standard_debug_overlay_v3","standard_debug_metrics_v4","standard_debug_mode_v5"):
            raise PatchError("Unexpected runtime consumer")
        fields={k:str(v) for k,v in values.items()}
        if consumer in ("standard_debug_overlay_v3","standard_debug_metrics_v4","standard_debug_mode_v5"):
            flag=q[key].get("overlay_enabled")
            if flag not in (("0","1","2") if consumer=="standard_debug_mode_v5" else ("0","1")):raise PatchError("Invalid scoped overlay flag")
            fields["overlay_enabled"]=flag
        if consumer=="standard_debug_metrics_v4":
            from .overlay_metrics import parse_fields
            fields.update({k:str(v) for k,v in parse_fields(q[key]).items()})
        fields["runtime_consumer"]=consumer;p[key]=fields
    buf=io.StringIO();p.write(buf);raw=buf.getvalue().encode("ascii")
    if not records or len(raw)>256*1024 or any(len(line)>4096 for line in raw.splitlines()):
        raise PatchError("Merged runtime INI exceeds supported reader bounds")
    for data,d in records:
        if H.read_values(raw,d["section"])!=H.read_values(data,d["section"]):
            raise PatchError("Merged runtime profile differs")
        q=C.parser();q.optionxform=str;q.read_string(data.decode("ascii"))
        for k in ("overlay_enabled",*__import__("xbetune.overlay_metrics",fromlist=["KEYS"]).KEYS):
            if q[d["section"]].get(k)!=p[d["section"]].get(k):raise PatchError("Merged overlay setting differs")
    return raw

def prepare(folder,session,out,*,mode="basic",heartbeat=False,ledger=False,helper=None,
            packer="",reviewed=False,progress=lambda t:None,stopped=lambda:False,metric_controls=False,mode_controls=False):
    if reviewed is not True or not A.confirmed_baseline(session) or session.get("phase")!="test":
        raise PatchError("Reviewed diagnostic preparation requires a confirmed clean game test")
    folder=Path(folder).resolve();out=Path(out)
    if out.parent.resolve()!=folder or not out.name.startswith("diagnostic-controls-") or out.exists() or out.is_symlink():
        raise PatchError("Choose a new isolated diagnostic directory")
    _,manifest=M.verify(folder,session)
    sparse=bool(manifest.get("incremental"))
    if sparse and session["hardware"].get("environment")!="original_xbox":raise PatchError("Sparse linked diagnostics require the installed original Xbox game")
    clean_root=folder/session["current"]["directory"]/"game"
    paths=_safe_tree(clean_root)
    rows=manifest["members"]
    if len({r["path"].casefold() for r in rows})!=len(rows):raise PatchError("Ambiguous executable paths")
    actual={p.relative_to(clean_root).as_posix().casefold() for p in paths if p.suffix.lower()==".xbe"}
    if actual!={r["path"].casefold() for r in rows}:raise PatchError("Executable inventory differs")
    ini_name=C.choose_name(clean_root);results=[];prepared={};records=[]
    base_cfg=manifest.get("configuration") or {}
    with tempfile.TemporaryDirectory(prefix=".multi-diagnostics-",dir=folder) as td:
        root=Path(td)/"bundle";root.mkdir();targets=root/"targets";targets.mkdir()
        for i,row in enumerate(rows):
            if stopped():raise PatchError("Cancelled")
            rel=row["path"];src=M.safe(clean_root,rel);sha=A.digest(src)
            if sha!=row["patched_sha256"]:raise PatchError("Clean member changed")
            tid=E.target_id(rel,row["source_sha256"])
            if row.get("target_id") not in (None,tid):raise PatchError("Executable target identity differs")
            progress(f"Checking diagnostics for executable {i+1} of {len(rows)}: {rel}")
            record={"path":rel,"target_id":tid,"original_sha256":row["source_sha256"],
                    "clean_sha256":sha,"status":"retained","reason":"","ledger":False,
                    "individual_compatibility":"unverified","execution_confirmed":False}
            control=targets/tid
            hardware=H.scoped_values(base_cfg,rel,row["source_sha256"],session["hardware"])
            try:
                v=S.export_reviewed(src,control,relative_xbe=rel,ini_name=ini_name,mode=mode,
                    heartbeat=heartbeat,ledger=ledger,helper=helper,hardware=hardware,
                    reviewed=True,progress=progress,stopped=stopped,ini_overlay=metric_controls or mode_controls,metric_controls=metric_controls,mode_controls=mode_controls)
            except (PatchError,ValueError) as exc:
                if stopped():raise PatchError("Cancelled")
                record["reason"]=str(exc)[:1000];results.append(record);continue
            e=json.loads((control/"composition.json").read_text(encoding="utf-8"))
            if e["source_sha256"]!=sha or e["mapped_bytes"]!=32768:raise PatchError("Member composition differs")
            for stage,key in zip(STAGES,KEYS):
                if A.digest(M.safe(control/stage,rel))!=e[key]:raise PatchError("Member control identity differs")
            m,_,_=load(control/"combined/runtime-probe.json")
            if m["configuration"]["path"]!=rel or m["configuration"]["ini_name"]!=ini_name:
                raise PatchError("Runtime member scope differs")
            data=C.verify(control/"combined",{"name":ini_name,"sha256":m["ini_sha256"]})
            records.append((data,m["configuration"]))
            record.update(status="instrumented",ledger=v["ledger"],reason=v.get("ledger_unavailable_reason") or "",
                          ini_overlay_control=bool(v.get("ini_overlay_control")),metric_controls=bool(v.get("metric_controls")),mode_controls=bool(v.get("mode_controls")),
                          controls={stage:e[key] for stage,key in zip(STAGES,KEYS)})
            results.append(record);prepared[rel]=(control,e)
        if not prepared:
            result={"schema":"xbetune-multi-diagnostics-v1","parent_bundle_sha256":session["current"]["sha256"],
                "session_id":session.get("id"),"hardware":session["hardware"],
                    "members":results,"missing_targets":manifest.get("missing_targets",[]),
                    "controls":[],"guest_verified":False,"aggregate_reserved_bytes":0}
            M.verify(folder,session)
            if stopped():raise PatchError("Cancelled")
            out.mkdir()
            try:A.atomic(out/"multi-diagnostics.json",result)
            except BaseException:shutil.rmtree(out);raise
            return {"schema":"xbetune-multi-diagnostics-export-v1","output_directory":str(out),
                    "instrumented":0,"retained":len(rows),"members":results,
                    "media":{"ready":0,"controls":[],"reason":"No compatible executable diagnostic hooks found; clean game remains unchanged."},
                    "guest_verified":False}
        raw=merge_ini(records);cfg={"name":ini_name,"sha256":hashlib.sha256(raw).hexdigest()}
        # Every local runtime manifest identifies the exact merged deployed INI.
        for control,e in prepared.values():
            for stage in ("runtime-only","combined"):
                d=control/stage;mp=d/"runtime-probe.json";m,_,_=load(mp)
                (d/ini_name).write_bytes(raw);m["ini_sha256"]=cfg["sha256"]
                A.atomic(mp,m);load(mp);C.verify(d,cfg)
        total=sum(p.stat().st_size for p in paths)
        copies=8 if session["hardware"].get("environment")=="xemu" else 4
        if shutil.disk_usage(root).free<copies*(total+32768*len(prepared)+len(raw))+128*1024*1024:
            raise PatchError("Not enough space for four complete diagnostic game copies")
        controls=[]
        for stage,key in zip(STAGES,KEYS):
            if stopped():raise PatchError("Cancelled")
            directory=root/stage;directory.mkdir();game=directory/"game";game.mkdir()
            stage_rows=[]
            for base,dirs,_ in __import__("os").walk(clean_root,followlinks=False):
                for name in dirs:
                    d=Path(base)/name
                    if d.is_symlink():raise PatchError("Clean game directory changed")
                    (game/d.relative_to(clean_root)).mkdir(parents=True,exist_ok=True)
            for p in paths:
                if stopped():raise PatchError("Cancelled")
                rel=p.relative_to(clean_root).as_posix();dest=game/rel;dest.parent.mkdir(parents=True,exist_ok=True)
                if p.is_symlink() or not p.is_file():raise PatchError("Clean game file changed")
                src=M.safe(prepared[rel][0]/stage,rel) if rel in prepared else p
                shutil.copy2(src,dest)
            for row in rows:
                rel=row["path"];expected=prepared[rel][1][key] if rel in prepared else row["patched_sha256"]
                if A.digest(M.safe(game,rel))!=expected:raise PatchError("Diagnostic game executable differs")
                stage_rows.append({"path":rel,"patched_sha256":expected})
            active_cfg=cfg if stage in ("runtime-only","combined") else None
            if active_cfg:
                (directory/ini_name).write_bytes(raw);C.copy(directory,game,cfg)
            if base_cfg.get("name"):C.verify(game,base_cfg)
            require_copy(game,clean_root,changed_executables={r["path"].casefold() for r in stage_rows if r["path"] in prepared and stage!="clean"})
            output="game";status="changed_files_ready" if sparse else "ready"
            if session["hardware"].get("environment")=="xemu":
                try:
                    if not packer:raise PatchError("Verified xdvdfs packer required")
                    M.pack(directory,stage_rows,packer,progress,active_cfg,canonical_config=False,
                           extra_configuration=base_cfg if base_cfg.get("name") else None)
                    output="test.iso"
                except Exception as exc:
                    status="blocked";output="game"
                    controls.append({"control":stage,"status":status,"output":output,"reason":str(exc)[:1000]})
                    continue
            controls.append({"control":stage,"status":status,"output":output,
                             "ini_sha256":cfg["sha256"] if active_cfg else None,"members":stage_rows})
        M.verify(folder,session)
        if stopped() or out.exists():raise PatchError("Cancelled or output changed")
        result={"schema":"xbetune-multi-diagnostics-v1","parent_bundle_sha256":session["current"]["sha256"],
                "session_id":session.get("id"),"hardware":session["hardware"],
                "members":results,"missing_targets":manifest.get("missing_targets",[]),
                "configuration":cfg,"controls":controls,"guest_verified":False,"changed_files_only":sparse,
                "max_added_bytes_per_instrumented_xbe":32768,"aggregate_reserved_bytes":32768*len(prepared)}
        A.atomic(root/"multi-diagnostics.json",result)
        out.mkdir()
        try:
            for child in root.iterdir():shutil.move(str(child),str(out/child.name))
        except BaseException:
            shutil.rmtree(out);raise
    return {"schema":"xbetune-multi-diagnostics-export-v1","output_directory":str(out),
            "instrumented":len(prepared),"retained":len(rows)-len(prepared),"members":results,
            "media":{"ready":sum(r["status"]=="ready" for r in controls),"changed_files_ready":sum(r["status"]=="changed_files_ready" for r in controls),"controls":controls},
            "ini_overlay_control":any(r.get("ini_overlay_control") for r in results),"metric_controls":any(r.get("metric_controls") for r in results),"mode_controls":any(r.get("mode_controls") for r in results),"guest_verified":False}
