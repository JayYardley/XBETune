"""Session-local diagnostic evidence for ordering already eligible isolation tests.

Rebuild leads from bounded observations, not editable summary.json. The
instrumented candidate is a different executable from the parent clean
patch: observations may prioritize investigation but never establish its
failure, authorize writes, or train shared compatibility.
"""
import json,re
from pathlib import Path
from . import auto_pipeline as A,patch_config as C,executable_state as E
from . import multi_game as M
from .multi_live import read_json,update_summary
from .surface_ledger import clean as clean_ledger
from .runtime_readback import load
from .patch import PatchError

MAX_BUNDLES=16
MAX_RUNS=16
MAX_RECORDS=1800
HEX32=re.compile(r"[0-9a-f]{32}")
SEQ=re.compile(r"[0-9]{6}\.json")

def bounded_dirs(root,pattern,limit):
    if root.is_symlink() or not root.is_dir():return []
    # Refuse incomplete arbitrary subsets when a directory exceeds its bound.
    rows=[]
    for p in root.iterdir():
        if not pattern(p.name):continue
        if p.is_symlink() or not p.is_dir():continue
        rows.append(p)
        if len(rows)>limit:raise ValueError("Diagnostic directory limit reached")
    return sorted(rows)

def scope(folder,s,manifest,bundle):
    idx=bundle/"multi-diagnostics.json"
    meta=read_json(idx);sha=A.digest(idx)
    if (meta.get("schema")!="xbetune-multi-diagnostics-v1"
        or meta.get("parent_bundle_sha256")!=s["current"]["sha256"]
        or meta.get("session_id")!=s["id"] or meta.get("hardware")!=s["hardware"]):
        return None
    if not any(c.get("control")=="combined" and c.get("status")=="ready" for c in meta["controls"]):return None
    cfg=meta["configuration"];game=bundle/"combined"/"game"
    if game.is_symlink() or (bundle/"combined").is_symlink():return None
    ini=C.verify(game,cfg)
    original={r["target_id"]:r for r in manifest["members"] if r.get("target_id")}
    members={}
    for r in meta["members"]:
        tid=r["target_id"];parent=original.get(tid)
        if tid in members or not parent or r["path"]!=parent["path"] or r["original_sha256"]!=parent["source_sha256"] or r["clean_sha256"]!=parent["patched_sha256"]:
            raise ValueError("Diagnostic member differs from active test")
        if E.target_id(r["path"],r["original_sha256"])!=tid:raise ValueError("Invalid target identity")
        if r["status"]=="instrumented":
            candidate=r["controls"]["combined"];C.hash_value(candidate)
            if A.digest(M.safe(game,r["path"]))!=candidate:raise ValueError("Diagnostic member changed")
            base=M.safe(bundle/"targets",tid+"/combined")
            m,_,n=load(base/"runtime-probe.json")
            if (n!=48 or m["source_sha256"]!=r["clean_sha256"] or m["patched_sha256"]!=candidate
                or m["configuration"]["path"]!=r["path"] or m["configuration"]["ini_name"]!=cfg["name"]
                or m["ini_sha256"]!=cfg["sha256"] or C.verify(base,cfg)!=ini):
                raise ValueError("Diagnostic manifest differs")
            members[tid]=r
        elif r["status"]=="retained":
            if A.digest(M.safe(game,r["path"]))!=r["clean_sha256"]:raise ValueError("Retained member changed")
            members[tid]=None
        else:raise ValueError("Invalid member status")
    if set(members)!=set(original):raise ValueError("Diagnostic inventory differs")
    return sha,cfg,{k:v for k,v in members.items() if v is not None}

def observations(bundle,sha,cfg,members,parent_sha):
    runs=bounded_dirs(bundle/"observations",lambda n:bool(HEX32.fullmatch(n)),MAX_RUNS)
    for run in runs:
        result={};seen=set()
        for tid,row in members.items():
            root=run/tid
            if root.is_symlink() or not root.is_dir():continue
            expected={"schema":"xbetune-multi-live-v1","status":"observed","run_id":run.name,
                      "bundle_sha256":parent_sha,"diagnostic_index_sha256":sha,"target_id":tid,
                      "relative_xbe":row["path"],"original_sha256":row["original_sha256"],
                      "clean_sha256":row["clean_sha256"],"patched_sha256":row["controls"]["combined"],
                      "ini_name":cfg["name"],"ini_sha256":cfg["sha256"],
                      "remote_ini_verified_before_after":True,"full_running_image_hash_verified":False,
                      "individual_compatibility":"unverified"}
            summary=None
            files=[]
            for path in root.iterdir():
                if not SEQ.fullmatch(path.name):continue
                files.append(path)
                if len(files)+len(seen)>MAX_RECORDS:raise ValueError("Observation limit reached")
            for path in sorted(files):
                record=read_json(path,64*1024);seq=int(path.stem)
                if (not 1<=seq<=MAX_RECORDS or seq in seen or type(record.get("sequence"))!=int or record["sequence"]!=seq
                    or any(record.get(k)!=v for k,v in expected.items())
                    or record.get("remote_ini_verified_before_after") is not True
                    or record.get("full_running_image_hash_verified") is not False):
                    raise ValueError("Observation revision differs")
                if record.get("surface_ledger") is not None and clean_ledger(record["surface_ledger"]) is None:
                    raise ValueError("Invalid ledger observation")
                seen.add(seq);summary=update_summary(summary,record)
            if summary:
                result[tid]={**summary,"run_id":run.name,"diagnostic_index_sha256":sha,
                             "bundle_sha256":parent_sha,"evidence_scope":"instrumented_revision_local_observations",
                             "automatic_patch_authorized":False}
        yield result

def collect(folder,s,manifest):
    """Optional evidence cannot block the ordinary clean patch workflow."""
    leads={};warnings=[]
    try:bundles=bounded_dirs(Path(folder),lambda n:n.startswith("diagnostic-controls-"),MAX_BUNDLES)
    except (OSError,ValueError) as exc:return {},[str(exc)]
    for bundle in bundles:
        try:
            scoped=scope(folder,s,manifest,bundle)
            if scoped is None:continue
            sha,cfg,members=scoped
            # No partial trust of a run whose observation validation fails.
            complete=list(observations(bundle,sha,cfg,members,s["current"]["sha256"]))
            for run in complete:
                for tid,value in run.items():
                    old=leads.get(tid)
                    if old is None or rank(value)>rank(old):leads[tid]=value
        except (PatchError,OSError,ValueError,KeyError,TypeError,RuntimeError,AttributeError) as exc:
            warnings.append((bundle.name+": "+str(exc))[:300])
    return leads,warnings[:MAX_BUNDLES]

def rank(v):
    # A measured HRESULT failure is useful, but nominal bytes alone never
    # prove exhaustion. Do not compare nominal peaks between unrelated games.
    if not v:return 0
    if v.get("max_observed_failed_creations",0)>0:return 2
    if v.get("ledger_valid_samples",0)>0 and v.get("max_observed_nominal_peak_bytes"):return 1
    return 0

def order(changed,leads):
    return sorted(changed,key=lambda tid:-rank(leads.get(tid)))

def persist(folder,s,leads):
    for tid,value in leads.items():
        p=E.file(folder,tid)
        if not p.is_file() or p.stat().st_size>E.MAX_RECORD_BYTES:continue
        r=json.loads(p.read_text(encoding="utf-8"))
        if (r.get("schema")!=E.SCHEMA or r.get("target_id")!=tid
            or r.get("path")!=value["relative_xbe"] or r.get("source_sha256")!=value["original_sha256"]
            or r.get("hardware")!=s["hardware"]):continue
        history=r.setdefault("diagnostic_investigations",[])
        key=(value["diagnostic_index_sha256"],value["run_id"],value["latest_sequence"])
        if any((v["diagnostic_index_sha256"],v["run_id"],v["latest_sequence"])==key for v in history):continue
        if len(history)>=64:continue
        history.append(value);E.save(folder,r)
