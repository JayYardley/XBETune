"""Local, explicitly associated persistent diagnostics for next-test ranking.

A checksum-valid log is not cryptographically authenticated or proof of
which executable ran. The user confirms the same reproduced outcome and
supplies a locally generated reviewed manifest and diagnostic XBE. Never
use this evidence to authorize patch locations or qualify gameplay.
"""
from pathlib import Path
import hashlib,json
from .reports import hashval
from .offline_trace import decode,failure_snapshots,MAX_RECORDS,RECORD
from .patch import PatchError
MAX_MANIFEST=64*1024
MAX_IMAGE=64*1024*1024
OUTCOMES={"black_screen","freeze","crash"}
SCHEMAS={"xbetune-offline-trace-manifest-v1","xbetune-offline-failure-manifest-v1"}
SIDE_SCHEMA="xbetune-local-offline-retest-v1"

def bounded(path,limit):
    p=Path(path)
    if p.is_symlink() or not p.is_file() or p.stat().st_size>limit:raise PatchError("Missing or oversized local diagnostic file")
    raw=p.read_bytes()
    if len(raw)>limit:raise PatchError("Oversized local diagnostic file")
    return raw

def sha(raw):return hashlib.sha256(raw).hexdigest()

def parent(folder,s):
    history=s.get("history",[])
    h=history[-1] if history else {}
    k=h.get("key","")
    if (s.get("phase") not in ("prepare","exhausted","blocked") or h.get("outcome") not in OUTCOMES
        or not isinstance(k,str) or not k.startswith("plan:") or not hashval(k[5:])
        or not hashval(h.get("sha256")) or not h.get("report_id") or h["report_id"] not in s.get("reports",[])
        or not hashval(s.get("source_sha256")) or not s.get("hardware_confirmed")):
        raise PatchError("No matching failed local test awaits diagnostic refinement")
    d=h.get("directory","")
    if not isinstance(d,str) or Path(d).name!=d or not d.startswith("test-"):raise PatchError("Invalid local parent directory")
    p=Path(folder)/d
    if p.is_symlink() or sha(bounded(p/"default.xbe",MAX_IMAGE))!=h["sha256"]:raise PatchError("Local failed executable identity differs")
    m=json.loads(bounded(p/"default.xbe.xbetune-lab.json",MAX_MANIFEST*16))
    if (m.get("source_sha256")!=s["source_sha256"] or m.get("patched_sha256")!=h["sha256"]
            or m.get("plan_sha256")!=k[5:]):raise PatchError("Local parent manifest identity differs")
    return h

def parse_observations(raw,kind,variant,sites):
    if type(variant)!=int or not 1<=variant<=0xffffffff:raise PatchError("Invalid diagnostic variant")
    if not isinstance(sites,list) or not 1<=len(sites)<=19:raise PatchError("Invalid diagnostic site map")
    if kind=="failure":
        result=failure_snapshots(raw,variant=variant,sites=sites)
        events=result["observations"]
    elif kind=="startup":
        if any(v!="HRESULT" for v in sites):raise PatchError("Unsupported startup return type")
        result=decode(raw,variant=variant,site_count=len(sites))
        events=result["events"]
    else:raise PatchError("Unknown trace kind")
    if not events or result["tail_problem"] is not None:raise PatchError("No complete consistent diagnostic record stream")
    return result

def site_map(m):
    if m.get("schema")=="xbetune-offline-failure-manifest-v1":
        return "failure",m.get("site_kinds")
    if m.get("schema")=="xbetune-offline-trace-manifest-v1":
        sites=m.get("sites")
        if not isinstance(sites,list) or not 1<=len(sites)<=19 or any(not isinstance(v,dict) or v.get("index")!=i for i,v in enumerate(sites)):
            raise PatchError("Invalid startup site indices")
        return "startup",[v.get("return_type") for v in sites]
    raise PatchError("Unsupported reviewed offline trace manifest")

def path_for(folder,h):
    root=Path(folder)/"offline-retests"
    if root.is_symlink():raise PatchError("Invalid offline evidence directory")
    return root/(h["sha256"]+".json")

def import_retest(folder,s,diagnostic,manifest,log,*,outcome):
    h=parent(folder,s)
    if outcome!=h["outcome"]:raise PatchError("Reproduce the same failed checkpoint before importing")
    m=json.loads(bounded(manifest,MAX_MANIFEST))
    if not isinstance(m,dict) or m.get("schema") not in SCHEMAS or m.get("parent_sha256")!=h["sha256"]:
        raise PatchError("Diagnostic manifest does not identify the failed executable")
    if m.get("source_sha256",s["source_sha256"])!=s["source_sha256"]:raise PatchError("Diagnostic source identity differs")
    data=bounded(diagnostic,MAX_IMAGE);ds=sha(data)
    if ds!=m.get("patched_sha256") or ds in (h["sha256"],s["source_sha256"]) or data[:4]!=b"XBEH":
        raise PatchError("Diagnostic executable identity differs")
    kind,sites=site_map(m);raw=bounded(log,MAX_RECORDS*RECORD)
    try:result=parse_observations(raw,kind,m.get("variant"),sites)
    except ValueError as exc:raise PatchError("Invalid offline trace: "+str(exc)) from exc
    row={"schema":SIDE_SCHEMA,"source_sha256":s["source_sha256"],"parent_sha256":h["sha256"],
        "parent_key":h["key"],"parent_report_id":h["report_id"],"configuration_identity":h.get("configuration_identity"),
        "hardware":s["hardware"],"outcome":outcome,"diagnostic_sha256":ds,
        "kind":kind,"variant":m["variant"],"sites":sites,"trace_hex":raw.hex(),"trace_sha256":sha(raw)}
    p=path_for(folder,h);p.parent.mkdir(exist_ok=True)
    if p.exists():
        if json.loads(bounded(p,MAX_MANIFEST))!=row:raise PatchError("Conflicting offline evidence for this exact parent")
    else:
        with p.open("x",encoding="utf-8") as stream:json.dump(row,stream,indent=2,sort_keys=True)
    return {"diagnostic_sha256":ds,"trace_sha256":row["trace_sha256"],"observation":result,
        "associated_local_files":True,"running_image_verified":False,"qualified":False}

def selection_hint(folder,s):
    """Read local evidence anew; untrusted or stale input is simply ignored."""
    try:
        h=parent(folder,s);row=json.loads(bounded(path_for(folder,h),MAX_MANIFEST))
        if (row.get("schema")!=SIDE_SCHEMA or row.get("source_sha256")!=s["source_sha256"]
            or row.get("parent_sha256")!=h["sha256"] or row.get("parent_key")!=h["key"]
            or row.get("parent_report_id")!=h["report_id"] or row.get("configuration_identity")!=h.get("configuration_identity")
            or row.get("hardware")!=s["hardware"] or row.get("outcome")!=h["outcome"]
            or not hashval(row.get("diagnostic_sha256")) or row["diagnostic_sha256"] in (h["sha256"],s["source_sha256"])):return None
        raw=bytes.fromhex(row["trace_hex"])
        if len(raw)>MAX_RECORDS*RECORD or sha(raw)!=row.get("trace_sha256"):return None
        result=parse_observations(raw,row["kind"],row["variant"],row["sites"])
    except (OSError,ValueError,TypeError,KeyError,AttributeError,PatchError):return None
    def hint(code,observation,next_action,memory):
        return {"code":code,"observation":observation,"next_action":next_action,"memory_priority":memory,
            "source":"local_offline_retest","running_image_verified":False}
    if row["kind"]=="failure":
        for r in result["observations"]:
            if r["kind"]=="pool_failure" and r.get("near_capacity_at_failure"):
                return hint("offline_pool_pressure","A reported matching offline retest recorded near-capacity internal pool failure.",
                    "Prefer a less aggressive already tested heap cut; inspect allocation size, fragmentation and graphics headroom separately.",True)
        if any(r["kind"]=="allocator_null" and r.get("requested_bytes",0)>0 for r in result["observations"]):
            return hint("offline_allocator_failure","A selected allocator returned null in the offline retest.",
                "Compare physical headroom, alignment and resource lifetimes; do not infer that another heap cut is safe.",True)
    else:
        if any(e["phase"]=="return" and e["eax"]&0x80000000 for e in result["events"]):
            return hint("graphics_call_error","A reviewed device call returned a failing HRESULT in the offline retest.",
                "Inspect the exact presentation parameters and isolate device creation changes.",False)
    return None
