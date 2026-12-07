"""Structured, opt-in test evidence. No executable bytes, paths or logs are published."""
from pathlib import Path
from hashlib import sha256
from collections import Counter
from datetime import datetime,timezone
import json,re,uuid,urllib.parse
from . import __version__
SCHEMA="xbetune-report-v1"
REPO="https://github.com/JayYardley/XBETune"
OUTCOMES=("works","black_screen","freeze","crash","distorted","slow","hud","fmv","no_improvement","no_patch","unknown")
STAGES=("startup","intro","menu","gameplay","transition","unknown")
TRI=("yes","no","unknown")
def enum(value,choices):
    return value if value in choices else "unknown"
def token(value,limit=120):
    return value[:limit] if isinstance(value,str) and re.fullmatch(r"[A-Za-z0-9_.:+ -]+",value) else ""
def hashval(value):
    return value if isinstance(value,str) and re.fullmatch("[a-f0-9]{64}",value) else ""
def manifest_report(m,obs,hardware,identity=None):
    identity=identity or {}
    source=hashval(m.get("source_sha256"));patched=hashval(m.get("patched_sha256"))
    if not source or not patched:raise ValueError("Missing verified experiment identity")
    h={"environment":enum(obs.get("environment"),("xemu","original_xbox")),"ram_mb":hardware.get("ram_mb") if hardware.get("ram_mb") in (64,128,256) else None,
       "cpu_mhz":hardware.get("cpu_mhz") if type(hardware.get("cpu_mhz"))==int and 100<=hardware["cpu_mhz"]<=2000 else None,
       "encoder":enum(hardware.get("encoder"),("Conexant","Focus","Xcalibur")),
       "cable":enum(hardware.get("cable"),("component","composite","s_video","hdmi")),
       "bios":enum(hardware.get("bios"),("Cerbios","Cerbios debug","stock","other")),
       "region":enum(hardware.get("region"),("PAL","NTSC"))}
    target=m.get("target_resolution",[])
    if not isinstance(target,list) or len(target)!=2 or any(type(x)!=int or not 1<=x<=8192 for x in target):target=[]
    # Patch IDs and fingerprints are identifiers, never raw instructions or bytes.
    ids=[token(v) for v in m.get("patch_ids",[])[:128] if token(v)]
    options=[token(v) for v in m.get("options",[])[:16] if token(v)]
    report={"schema":SCHEMA,"report_id":uuid.uuid4().hex,"utc":datetime.now(timezone.utc).isoformat(),
            "version":__version__,"source_sha256":source,"patched_sha256":patched,
            "title_id":token(str(identity.get("title_id",""))),
            "stage":token(m.get("stage","")),"target":target,"patch_ids":ids,"patch_count":len(m.get("patch_ids",[])),
            "plan_sha256":hashval(m.get("plan_sha256")),
            "techniques":sorted(set(token(v.get("category","")) for v in m.get("patch_groups",[])[:128] if isinstance(v,dict) and token(v.get("category","")))),
            "author":"Mulzoffh" if m.get("author")=="Mulzoffh" else "XBETune",
            "source_revision":token(m.get("source_revision","")),"option_key":token(m.get("option_key","")),"options":options,
            "hardware":h,"outcome":enum(obs.get("outcome"),OUTCOMES),"when":enum(obs.get("when"),STAGES),
            "baseline":enum(obs.get("baseline"),TRI),"audio":enum(obs.get("audio"),TRI),"signal":enum(obs.get("signal"),TRI),
            "boots":obs.get("boots") if type(obs.get("boots")) is bool else None,
            "video_displayed":obs.get("video_displayed") if type(obs.get("video_displayed")) is bool else None,
            "hud_ok":obs.get("hud_ok") if type(obs.get("hud_ok")) is bool else None,
            "perspective_ok":obs.get("perspective_ok") if type(obs.get("perspective_ok")) is bool else None}
    from .revision import DEVELOPMENT_REVISION
    report["development_revision"]=DEVELOPMENT_REVISION
    delivery=obs.get("test_delivery")
    if delivery in ("ftp_readback","disc_prepared","manual_unverified"):report["test_delivery"]=delivery
    from .launch_identity import STATES as launch_states
    if obs.get("launch_identity") in launch_states:report["launch_identity"]=obs["launch_identity"]
    from .qualification import clean_control
    control=clean_control(m.get("diagnostic_control"))
    if control and report["stage"] in ("diagnostic-overlay-storage-only","diagnostic-overlay-hook-only"):report["diagnostic_control"]=control
    from .quality_selection import report_fields
    report.update(report_fields(m))
    from .gameplay_integrity import clean as clean_symptom
    symptom=clean_symptom(obs.get("gameplay_symptom"),report["outcome"])
    if symptom:report["gameplay_symptom"]=symptom
    for k,maxval in (("fps",1000),("ram_free_mib",256)):
        v=obs.get(k);report[k]=v if type(v) in (int,float) and 0<=v<=maxval else None
    allocation=clean_allocation_inventory(m.get("allocation_inventory"))
    if allocation is not None:report["allocation_inventory"]=allocation
    from .allocation_order import clean as clean_order
    order=clean_order(m.get("allocation_order"))
    if order is not None:report["allocation_order"]=order
    from .allocation_dependencies import clean as clean_dependencies
    dependencies=clean_dependencies(m.get("allocation_dependencies"))
    if dependencies is not None:report["allocation_dependencies"]=dependencies
    from .allocation_consumers import clean as clean_consumers
    consumers=clean_consumers(m.get("allocation_consumers"))
    if consumers is not None:report["allocation_consumers"]=consumers
    lifetime=clean_allocation_lifetime(m.get("allocation_lifetime"))
    if lifetime is not None:report["allocation_lifetime"]=lifetime
    heaps=clean_heap_inventory(m.get("heap_inventory"))
    if heaps is not None:report["heap_inventory"]=heaps
    arenas=clean_arena_capacity(m.get("arena_capacity"))
    if arenas is not None:report["arena_capacity"]=arenas
    from .scale_paths import clean as clean_scaling
    scaling=clean_scaling(m.get("scaling_paths"))
    if scaling is not None:report["scaling_paths"]=scaling
    from .render_dependencies import clean as clean_render_dependencies
    rendering=clean_render_dependencies(m.get("render_dependencies"))
    if rendering is not None:report["render_dependencies"]=rendering
    from .nv2a_dependencies import clean as clean_gpu
    gpu=clean_gpu(m.get("nv2a_dependencies"))
    if gpu is not None:report["nv2a_dependencies"]=gpu
    from .allocation_layout import clean_gpu_links
    links=clean_gpu_links(m.get("gpu_allocation_links"))
    if links is not None:report["gpu_allocation_links"]=links
    from .surface_provenance import clean as clean_provenance
    provenance=clean_provenance(m.get("surface_provenance"))
    if provenance is not None:report["surface_provenance"]=provenance
    from .internal_resolution import clean as clean_internal
    internal=clean_internal(m.get("internal_resolution_inventory"))
    if internal is not None:report["internal_resolution_inventory"]=internal
    from .frame_analysis import clean as clean_timing
    timing=clean_timing(m.get("timing_inventory"))
    if timing is not None:report["timing_inventory"]=timing
    from .strategy_knowledge import clean as clean_strategy
    strategy=clean_strategy(m.get("strategy_signature"))
    if strategy is not None and report["stage"]=="research-"+strategy["kind"]+"-"+report["plan_sha256"][:16] and report["plan_sha256"]:report["strategy_signature"]=strategy
    from .overlay_checkout import clean as clean_overlay
    overlay=clean_overlay(m.get("testing_overlay"))
    if report["stage"]=="testing-overlay-control" and overlay is not None:report["testing_overlay"]=overlay
    from .storage_expansion import clean as clean_storage
    storage=clean_storage(m.get("storage_expansion"))
    if report["stage"]=="storage-expansion-control" and storage is not None:report["storage_expansion"]=storage
    ordering=clean_allocation_order_evidence(m.get("allocation_order_evidence"))
    if report["stage"] in ("allocation-order-720p","allocation-order-recovery-720p","allocation-order-diagnostic") and ordering is not None:report["allocation_order_evidence"]=ordering
    reservation_recovery=clean_reservation_recovery(m.get("reservation_recovery_evidence"))
    if report["stage"] in ("allocation-order-recovery-720p","allocation-order-diagnostic") and reservation_recovery is not None:report["reservation_recovery_evidence"]=reservation_recovery
    pacing=clean_combined_pacing(m.get("combined_pacing_evidence"))
    if report["stage"]=="combined-pacing-720p" and pacing is not None:report["combined_pacing_evidence"]=pacing
    recovery=clean_heap_recovery(m.get("heap_recovery_evidence"))
    if (m.get("stage")=="arena-reduction-display-720p" or str(m.get("stage","")).startswith("arena-reduction-display-720p-lean-")) and recovery is not None:report["heap_recovery_evidence"]=recovery
    return report

def clean_reservation_recovery(v):
    hashes=("ordering_sha256","ordering_plan_sha256","measured_sha256")
    ids=("ordering_report_id","measured_report_id")
    if not isinstance(v,dict) or any(not hashval(v.get(k)) for k in hashes) or v["ordering_sha256"]==v["measured_sha256"] or v.get("release_unpublished_on_starvation") is not True:return None
    if any(not isinstance(v.get(k),str) or not re.fullmatch("[a-f0-9]{32}",v[k]) for k in ids) or v[ids[0]]==v[ids[1]]:return None
    return {**{k:v[k] for k in hashes+ids},"release_unpublished_on_starvation":True}

def clean_allocation_order_evidence(v):
    if not isinstance(v,dict) or any(not hashval(v.get(k)) for k in ("parent_sha256","diagnostic_sha256")):return None
    rid=v.get("diagnostic_report_id");sizes=v.get("request_bytes")
    if not isinstance(rid,str) or not re.fullmatch("[a-f0-9]{32}",rid) or not isinstance(sizes,list) or len(sizes)!=2 or any(type(n)!=int or not 0<n<=256*1048576 for n in sizes) or sizes[0]>=sizes[1]:return None
    if v.get("allocator_ordinal") not in (165,166) or type(v.get("crosses_initialization_gap"))!=bool or v.get("null_reservation_fallback") is not True:return None
    return {k:v[k] for k in ("parent_sha256","diagnostic_sha256","diagnostic_report_id","request_bytes","allocator_ordinal","crosses_initialization_gap","null_reservation_fallback")}

def clean_combined_pacing(value):
    if not isinstance(value,dict):return None
    keys=("parent_sha256","parent_plan_sha256","baseline_diagnostic_sha256","modified_diagnostic_sha256")
    if any(not hashval(value.get(k)) for k in keys):return None
    if len({value[k] for k in ("parent_sha256","baseline_diagnostic_sha256","modified_diagnostic_sha256")})!=3:return None
    rid=value.get("parent_report_id")
    if not isinstance(rid,str) or not re.fullmatch("[a-f0-9]{32}",rid):return None
    if value.get("simulation_rate")!="within_tolerance" or any(value.get(k)!="same" for k in ("game_speed","audio","physics")):return None
    return {**{k:value[k] for k in keys},"parent_report_id":rid,"simulation_rate":"within_tolerance","game_speed":"same","audio":"same","physics":"same"}

def clean_heap_recovery(value):
    if not isinstance(value,dict) or not hashval(value.get("heap_sha256")):return None
    keys=("minimum_observed_delta_bytes","maximum_observed_delta_bytes","nominal_reduction_bytes")
    if any(type(value.get(k))!=int or not 0<value[k]<=256*1048576 or value[k]%4096 for k in keys):return None
    if value[keys[0]]>value[keys[1]] or type(value.get("checkpoint_pairs"))!=int or value["checkpoint_pairs"]!=8:return None
    return {"heap_sha256":value["heap_sha256"],**{k:value[k] for k in keys},"checkpoint_pairs":8}

def clean_arena_capacity(value):
    from .arena_capacity import LIMIT,COUNT_KEYS
    if not isinstance(value,dict) or type(value.get("truncated"))!=bool:return None
    c=value.get("counts")
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=LIMIT for k in COUNT_KEYS):return None
    if c["checked_bump_arenas"]+c["ambiguous_arenas"]>c["initialized_arenas"]:return None
    return {"counts":{k:c[k] for k in COUNT_KEYS},"truncated":value["truncated"]}

def clean_heap_inventory(value):
    from .heap_inventory import LIMIT,COUNT_KEYS,CONTEXTS
    if not isinstance(value,dict) or type(value.get("truncated"))!=bool:return None
    c=value.get("counts")
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=LIMIT for k in COUNT_KEYS):return None
    if c["anchor_slots"]!=sum(c[k] for k in CONTEXTS) or c["matched_release_slots"]+c["ambiguous_slots"]>c["anchor_slots"] or c["repeated_tag_groups"]>c["tag_groups"] or c["anchor_slots"]+c["tag_groups"]>LIMIT:return None
    out={"counts":{k:c[k] for k in COUNT_KEYS},"truncated":value["truncated"]}
    if "pointer_flow" in value:
        flow=value["pointer_flow"];keys=("forwarded_store_slots","forwarded_release_slots","matched_forwarded_slots")
        if not isinstance(flow,dict) or any(type(flow.get(k))!=int or not 0<=flow[k]<=c["anchor_slots"] for k in keys):return None
        if flow["matched_forwarded_slots"]>min(c["matched_release_slots"],flow["forwarded_store_slots"]+flow["forwarded_release_slots"]):return None
        out["pointer_flow"]={k:flow[k] for k in keys}
    return out

def clean_allocation_inventory(value):
    # Public summaries contain only fixed categories and bounded counts.
    from .allocation_inventory import KINDS,LIMIT
    if not isinstance(value,dict) or type(value.get("truncated"))!=bool:return None
    counts=value.get("counts")
    if not isinstance(counts,dict) or any(type(counts.get(k))!=int or not 0<=counts[k]<=LIMIT for k in KINDS):return None
    if sum(counts[k] for k in KINDS)>LIMIT:return None
    return {"counts":{k:counts[k] for k in KINDS},"truncated":value["truncated"]}

def clean_allocation_lifetime(value):
    from .allocation_lifetime import COUNT_KEYS,LIMIT
    if not isinstance(value,dict) or type(value.get("truncated"))!=bool:return None
    c=value.get("counts")
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=LIMIT for k in COUNT_KEYS):return None
    if sum(c[k] for k in COUNT_KEYS[:3])>LIMIT or sum(c[k] for k in COUNT_KEYS[3:])>LIMIT:return None
    return {"counts":{k:c[k] for k in COUNT_KEYS},"truncated":value["truncated"]}

def advice(r):
    if r.get("outcome")=="no_patch":
        out=["Investigate missing graphics recognition and unsupported engine structures for this exact revision."]
        a=clean_allocation_inventory(r.get("allocation_inventory"))
        if a and a["counts"]["surface_link"]:out.append("Decoded surface-linked allocation leads exist; examine their layout and size constraints. Static recognition is not runtime allocation evidence.")
        heaps=clean_heap_inventory(r.get("heap_inventory"))
        if heaps and heaps["counts"]["anchor_slots"]:out.append("Review persistent allocation-pointer slots and matching release references as heap leads; these are not verified ownership or safe resize targets.")
        return out
    if r.get("baseline")!="yes":return ["Confirm the original unpatched game works on the same hardware before attributing failure to the patch."]
    o=r.get("outcome")
    probe=r.get("stage_probe")
    from .failure_diagnosis import classify,clean_counts
    counts=clean_counts(probe)
    if counts and counts.get("mode") in ("allocation","memory_pair") and counts.get("null_returns",0)>0:
        out=["A selected memory allocation returned null. Investigate requested size, address range, alignment, available contiguous pages and earlier allocation lifetimes. This is not proof that reducing an arbitrary heap is safe."]
        a=clean_allocation_inventory(r.get("allocation_inventory"))
        if a and a["counts"]["surface_link"]:out.append("The original executable contains surface-linked allocation leads. Match the failing probe to its actual call before associating the failure with a surface.")
        lifetime=clean_allocation_lifetime(r.get("allocation_lifetime"))
        if lifetime and any(lifetime["counts"][k] for k in ("pool_pointer_pairs","contiguous_pointer_pairs")):out.append("Static allocation-to-release pointer-flow candidates exist. Trace actual execution and allocation lifetimes before changing heap capacity.")
        if probe.get("mode")=="memory_pair":out.append("Compare selected allocator and release entry counts across test stages. They are not outstanding allocations or live bytes.")
        return out
    if isinstance(probe,dict) and probe.get("mode")=="memory_pair":
        return ["Review paired allocation and release entry counts across test stages; independent call-site counts alone do not establish live allocations, leaks or free memory."]
    multi=clean_arena_multi(probe)
    if multi is not None:
        if multi["fault_flags"]:return ["Multi-writer observation was invalidated; restart the instrumented game."]
        return [f"{multi['observed_writers']} of {multi['writer_count']} selected checked writers ran. Shared peak is evidence only for those paths, not a safe smaller capacity."]
    highwater=clean_arena_highwater(probe)
    if highwater is not None:
        if highwater["fault_flags"]:return ["The selected arena writer observation was invalidated. Restart the instrumented title before collecting new evidence."]
        if not highwater["observations"]:return ["The selected arena cursor writer has not been observed; no peak can be inferred."]
        return ["Review the highest extent observed at the selected checked cursor writer. Other writers and paths are not covered; this is not a safe smaller capacity."]
    arena=clean_arena_usage(probe)
    if arena is not None:
        return ["Review sampled arena cursor usage and highest observed extent. Unobserved peaks, resets and unknown writers prevent deriving a safe smaller capacity from these measurements alone."]
    pressure=clean_allocation_pressure(probe)
    if pressure is not None:
        if not pressure["failure_observed"]:return ["No null return was captured at the selected contiguous allocation site; this does not establish that other allocations succeeded."]
        out=["A contiguous allocation returned null. Page statistics were collected afterward, not before the allocation."]
        if pressure["classification"]=="post_failure_aggregate_shortfall":out.append("Post-failure available pages are fewer than the page-rounded request. Investigate memory pressure; this does not establish the pre-call state.")
        elif pressure["classification"]=="aggregate_sufficient_cause_unknown":out.append("Post-failure aggregate free pages could cover the request. Investigate physical bounds, alignment, fragmentation or other allocator restrictions; the cause is unknown.")
        elif pressure["classification"]=="statistics_unavailable":out.append("The kernel statistics query failed; available pages are unknown.")
        else:out.append("The request size was zero; investigate the original caller.")
        return out
    ledger=clean_memory_ledger(probe)
    if ledger is not None:
        out=["Review continuous selected-call-site requested bytes and completed allocation lifetime in TSC ticks; these are not total RAM or calibrated seconds."]
        if ledger["fault_flags"]:out.append("The ledger was invalidated by a tracking fault; restart the instrumented title before measuring again.")
        if ledger["null_returns"]:out.append("The selected allocator returned null; inspect its actual allocation constraints.")
        return out
    trace=clean_memory_trace(probe)
    if trace is not None:
        out=["Review the bounded selected-call-site memory trace; completion order and requested bytes are not total physical memory usage."]
        if trace["null_returns"]:out.append("The observed allocator returned null; inspect its actual allocation constraints.")
        if trace["observed_peak_requested_bytes"] is None:out.append("Trace overflow or inconsistent pointer matching: current and peak totals were withheld.")
        return out
    diagnosis=classify(r)
    if diagnosis["code"] not in ("inconclusive","no_failure_evidence"):
        return [diagnosis["observation"],diagnosis["next_action"]]
    return {"black_screen":["Check TV signal and audio; investigate presentation/viewport if audio continues.","Try a simpler patch and lower framebuffer memory requirements."],
      "freeze":["Isolate the last working stage; investigate allocation or execution failures."],
      "crash":["Check patch boundaries, dependencies and device initialization."],
      "distorted":["Investigate render-target pitch, format, dimensions and viewport."],
      "slow":["Investigate MSAA, framebuffer costs, frame pacing and memory pressure."],
      "hud":["Investigate logical HUD dimensions and orthographic projection."],
      "fmv":["Investigate decoder buffers, video surfaces and minimum available RAM."],
      "works":["Retest menus, gameplay, cinematics and level transitions."],
      "no_improvement":["Investigate internal render targets, output-mode fallback and viewport; running is not proof of an HD improvement."],
      "no_patch":["Investigate missing graphics recognition and unsupported engine structures."]}.get(o,["Collect baseline, video and audio observations."])
def store(root,r):
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    p=root/(r["report_id"]+".json")
    with p.open("x",encoding="utf-8") as f:json.dump(r,f,indent=2)
    return p
def read_reports(root):
    out=[]
    for p in sorted(Path(root).glob("*.json")):
        try:
            if p.stat().st_size>65536:continue
            r=json.loads(p.read_text(encoding="utf-8"))
            if valid(r):out.append(r)
        except (OSError,ValueError,TypeError):continue
    return out
def valid(r):
    if not isinstance(r,dict) or r.get("schema")!=SCHEMA or not re.fullmatch("[a-f0-9]{32}",str(r.get("report_id",""))) or not hashval(r.get("source_sha256")) or not hashval(r.get("patched_sha256")) or r.get("outcome") not in OUTCOMES:return False
    h=r.get("hardware")
    if not isinstance(h,dict):return False
    if h.get("ram_mb") not in (None,64,128,256) or (h.get("cpu_mhz") is not None and (type(h["cpu_mhz"])!=int or not 100<=h["cpu_mhz"]<=2000)):return False
    if any(not isinstance(h.get(k),str) for k in ("environment","encoder","cable","bios","region")):return False
    if not isinstance(r.get("stage"),str) or len(r["stage"])>120:return False
    if not isinstance(r.get("patch_ids"),list) or len(r["patch_ids"])>128 or any(not isinstance(i,str) or len(i)>120 for i in r["patch_ids"]):return False
    if "diagnostic_control" in r:
        from .qualification import clean_control
        if clean_control(r["diagnostic_control"])!=r["diagnostic_control"] or r["stage"] not in ("diagnostic-overlay-storage-only","diagnostic-overlay-hook-only"):return False
    if "development_revision" in r and (type(r["development_revision"])!=int or not 0<r["development_revision"]<10000000):return False
    if "test_delivery" in r and r["test_delivery"] not in ("ftp_readback","disc_prepared","manual_unverified"):return False
    if "launch_identity" in r:
        from .launch_identity import STATES as launch_states
        if r["launch_identity"] not in launch_states:return False
    if "overlay_status" in r:
        from .overlay_status import clean_public
        if clean_public(r["overlay_status"])!=r["overlay_status"]:return False
    if "configuration_identity" in r:
        from .ini_editor import NAME
        identity=r["configuration_identity"]
        if not isinstance(identity,dict) or set(identity)!={"ini_sha256","ini_name","relative_xbe_sha256"} or not hashval(identity["ini_sha256"]) or not hashval(identity["relative_xbe_sha256"]) or not NAME.fullmatch(str(identity["ini_name"])):return False
    return True

def plan_hash(recipes):
    # Hash actual modifications, not merely a finding ID or stage label.
    items=sorted((r.va,r.expected.hex(),r.new.hex()) for r in recipes)
    return sha256(json.dumps(items,separators=(",",":")).encode()).hexdigest()

def fetch_shared(max_pages=10):
    import urllib.request
    reports=[]
    for page in range(1,max_pages+1):
        url=f"https://api.github.com/repos/JayYardley/XBETune/issues?state=all&per_page=100&page={page}"
        req=urllib.request.Request(url,headers={"Accept":"application/vnd.github+json","User-Agent":"XBETune-reports"})
        with urllib.request.urlopen(req,timeout=10) as f:
            data=f.read(8*1024*1024+1)
        if len(data)>8*1024*1024:raise ValueError("Report page exceeds limit")
        items=json.loads(data)
        if not isinstance(items,list):raise ValueError("GitHub did not return issues")
        for item in items:
            if "pull_request" in item:continue
            reports.extend(parse_issue_reports(item))
        if len(items)<100:return reports,False
    return reports,True
def issue_url(r):
    if not valid(r):raise ValueError("Invalid report")
    body="XBETune structured test report (self-reported; not independently verified).\n\n"+chr(96)*3+"json\n"+json.dumps(r,ensure_ascii=True,separators=(",",":"))+"\n"+chr(96)*3
    # Keep the URL small enough for common browsers. Full report can be copied.
    url=REPO+"/issues/new?"+urllib.parse.urlencode({"title":"[Test report] "+r["outcome"]+" "+r["source_sha256"][:12],"body":body})
    if len(url)>7800:raise ValueError("Report too large for browser URL; copy the JSON into a new issue instead.")
    return url
def session_issue(records):
    if not records or len(records)>20 or any(not valid(v) for v in records):raise ValueError("Invalid test session")
    if len({v["source_sha256"] for v in records})!=1:raise ValueError("Reports must belong to the same game revision")
    title="[Test report] Session "+records[0]["source_sha256"][:12]
    body="XBETune automatic test session (self-reported; not independently verified).\n\n"+chr(96)*3+"json\n"+json.dumps({"schema":"xbetune-session-report-v1","reports":records},ensure_ascii=True,separators=(",",":"))+"\n"+chr(96)*3
    if len(body)>60000:raise ValueError("Session report exceeds GitHub's issue body limit")
    return title,body
def parse_issue_reports(issue):
    body=issue.get("body") or ""
    if not isinstance(body,str) or not str(issue.get("title","")).startswith("[Test report]") or len(body)>65536:return []
    m=re.search(r"\x60{3}json\s*(.*?)\s*\x60{3}",body,re.S)
    if not m:return []
    try:data=json.loads(m.group(1))
    except ValueError:return []
    if isinstance(data,dict) and data.get("schema")=="xbetune-session-report-v1":
        records=data.get("reports")
        if not isinstance(records,list) or not 1<=len(records)<=20 or not all(valid(v) for v in records):return []
        if len({v["source_sha256"] for v in records})!=1:return []
    else:records=[data] if valid(data) else []
    return [{**v,"issue":issue.get("number"),"state":issue.get("state")} for v in records]
def parse_issue(issue):
    records=parse_issue_reports(issue)
    return records[0] if records else None
def hardware_key(r):
    h=r.get("hardware",{})
    return tuple(h.get(k) for k in ("environment","ram_mb","cpu_mhz","encoder","cable","bios","region"))
def aggregate(reports):
    unique={r["report_id"]:r for r in reports if valid(r)}
    groups={}
    for r in unique.values():
        config=r.get("configuration_identity")
        key=(r["source_sha256"],r["patched_sha256"],hardware_key(r),tuple(sorted(config.items())) if config else ())
        row=groups.setdefault(key,{"source_sha256":key[0],"patched_sha256":key[1],"hardware":r["hardware"],"outcomes":Counter(),"issues":[]})
        if config:row["configuration_identity"]=config
        row["outcomes"][r["outcome"]]+=1
        if isinstance(r.get("issue"),int):row["issues"].append(r["issue"])
    return {"total":len(unique),"outcomes":dict(Counter(r["outcome"] for r in unique.values())),"groups":list(groups.values())}
def known_alternatives(game,key,external=False):
    """Single-option changes, plus pristine baseline; never invent combinations."""
    out=[]
    for i,o in enumerate(game["options"]):
        if key[i]!="1":continue
        alt=key[:i]+"0"+key[i+1:]
        if alt in game["combos"] and (not external or all(v["id"]!="overlay" or k=="0" for v,k in zip(game["options"],alt))):
            out.append((alt,"Disable "+o["label"]))
    baseline="0"*len(key)
    if baseline in game["combos"] and baseline!=key and all(k!=baseline for k,_ in out):out.append((baseline,"Restore original baseline"))
    return out
def rank_candidates(candidates,reports,source,hardware):
    """Only compare matching revision and complete identical hardware profiles."""
    h=hardware_key({"hardware":hardware})
    if any(v is None or v=="unknown" for v in h):return candidates
    def score(item):
        c=item[0]
        ok,bad=evidence_score(reports,source,hardware,plan=plan_hash(c.recipes))
        return ok-bad
    return sorted(candidates,key=score,reverse=True)
def reduced_variants(experiment,xbe,res):
    from dataclasses import replace
    from .test_lab import preflight
    units={}
    for r in experiment.recipes:units.setdefault(r.group or r.id,set()).add(r.id)
    out=[]
    for i,(name,remove) in enumerate(units.items()):
        # Remove dependent groups transitively; never break atomic groups.
        remove=set(remove)
        while True:
            old=len(remove)
            for r in experiment.recipes:
                if set(r.depends_on)&remove:remove.update(units[r.group or r.id])
            if len(remove)==old:break
        recs=tuple(r for r in experiment.recipes if r.id not in remove)
        if not recs:continue
        c=replace(experiment,key=experiment.key+"-reduce-"+str(i),title="Diagnostic: omit "+name,recipes=recs,
                  estimated_color_savings_bytes=None,estimated_depth_savings_bytes=None,
                  evidence=tuple(v for v in experiment.evidence if not v.startswith(("Nominal color-backbuffer storage reduction:","Nominal automatic depth storage reduction:"))),
                  description="Controlled removal experiment, not a complete HD patch. Compare with the original and the failed parent variant.")
        if not preflight(xbe,res,c)[0]:out.append(c)
    return out[:24]


def combined_reports(local,shared):
    # Local observations take precedence over copied public issues with same ID.
    return list({v["report_id"]:v for v in list(shared)+list(local) if valid(v)}.values())

def evidence_score(reports,source,hardware,*,plan=None,option=None,revision=None,configuration_identity=None):
    h=hardware_key({"hardware":hardware})
    if any(v is None or v=="unknown" for v in h):return (0,0)
    passed=failed=0
    for r in combined_reports(reports,[]):
        if r.get("stage") in ("diagnostic-retest","allocation-order-diagnostic","storage-expansion-control","testing-overlay-control"):continue
        if r["source_sha256"]!=source or hardware_key(r)!=h or r.get("baseline")!="yes":continue
        if r.get("configuration_identity")!=configuration_identity:continue
        if plan:
            if r.get("plan_sha256")!=plan or r.get("author")!="XBETune":continue
        elif option is not None:
            if r.get("author")!="Mulzoffh" or r.get("option_key")!=option or r.get("source_revision")!=revision:continue
        else:continue
        if r["outcome"]=="works":passed+=1
        elif r["outcome"] in ("black_screen","freeze","crash"):failed+=1
    return passed,failed

def rank_known(game,default,reports,source,hardware,revision,external=False):
    choices=[k for k in game["combos"] if "1" in k and (not external or all(o["id"]!="overlay" or bit=="0" for o,bit in zip(game["options"],k)))]
    def score(k):
        ok,bad=evidence_score(reports,source,hardware,option=k,revision=revision)
        return (ok-bad,k==default)
    return sorted(choices,key=score,reverse=True)

def save_shared_cache(root,reports):
    import os,tempfile
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=root,prefix="shared-")
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:json.dump([v for v in reports if valid(v)][:1000],f)
        os.replace(tmp,root/"shared-cache.json")
    finally:Path(tmp).unlink(missing_ok=True)

def load_shared_cache(root):
    try:
        p=Path(root)/"shared-cache.json"
        if p.stat().st_size>32*1024*1024:return []
        data=json.loads(p.read_text(encoding="utf-8"))
        return [v for v in data[:1000] if valid(v)] if isinstance(data,list) else []
    except (OSError,ValueError,TypeError):return []


def clean_allocation_pressure(sample):
    from .allocation_pressure import MAX_PAGES,classify,constraint_summary
    if not isinstance(sample,dict) or sample.get("mode")!="allocation_pressure":return None
    ordinal=sample.get("allocator_ordinal")
    observed=sample.get("failure_observed")
    if type(ordinal)!=int or ordinal not in (165,166) or type(observed)!=bool:return None
    out={"mode":"allocation_pressure","allocator_ordinal":ordinal,"failure_observed":observed}
    if not observed:return out
    def uint(v):return type(v)==int and 0<=v<=0xffffffff
    size=sample.get("requested_bytes");status=sample.get("statistics_status")
    if not uint(size) or not uint(status):return None
    keys=("total_pages","available_pages","cache_pages","pool_pages","stack_pages","image_pages")
    pages={k:sample.get(k) for k in keys}
    if status==0:
        if any(not uint(v) for v in pages.values()) or not 0<pages["total_pages"]<=MAX_PAGES or any(v>pages["total_pages"] for v in pages.values()):return None
    elif any(v is not None for v in pages.values()):return None
    result=classify(size,pages["available_pages"],status)
    if sample.get("classification")!=result:return None
    alignment=sample.get("alignment_bytes")
    if ordinal==166:
        if not uint(alignment):return None
        # Local samples have exact bounds. Sanitized reports retain only their
        # span, so advice can revalidate without reintroducing addresses.
        low=sample.get("lowest_physical");high=sample.get("highest_physical")
        if low is not None or high is not None:
            if not uint(low) or not uint(high):return None
            window=max(0,high-low+1)
        else:
            window=sample.get("physical_window_bytes")
            if type(window)!=int or not 0<=window<=0x100000000:return None
    else:
        if alignment is not None:return None
        window=None
    constraints=constraint_summary(size,window,alignment)
    # Recompute rather than trusting an uploaded classification.
    if any(k in sample and sample[k]!=v for k,v in constraints.items()):return None
    return {**out,"requested_bytes":size,"statistics_status":status,**pages,
            "alignment_bytes":alignment,"physical_window_bytes":window,"classification":result,**constraints}

def clean_memory_ledger(sample):
    from .memory_ledger import CAPACITY,FAULTS
    if not isinstance(sample,dict) or sample.get("mode")!="memory_ledger":return None
    keys=("events","allocation_returns","null_returns","release_returns","matched_releases","fault_flags")
    if any(type(sample.get(k))!=int or not 0<=sample[k]<=0xffffffff for k in keys):return None
    c={k:sample[k] for k in keys}
    ordinal=sample.get("allocator_ordinal")
    if type(ordinal)!=int or ordinal not in (14,15,165,166):return None
    if c["fault_flags"]&~sum(FAULTS) or c["events"]!=c["allocation_returns"]+c["release_returns"] or c["null_returns"]>c["allocation_returns"] or c["matched_releases"]>c["release_returns"]:return None
    live,current,peak,ticks=(sample.get(k) for k in ("live_allocations","observed_current_requested_bytes","observed_peak_requested_bytes","longest_completed_tsc_ticks"))
    if c["fault_flags"]:
        if any(v is not None for v in (live,current,peak,ticks)):return None
    else:
        if any(type(v)!=int for v in (live,current,peak)) or not 0<=live<=CAPACITY or not 0<=current<=peak<=0xffffffff or (not live and current):return None
        if c["release_returns"]!=c["matched_releases"] or c["allocation_returns"]-c["null_returns"]-c["matched_releases"]!=live:return None
        if c["matched_releases"]:
            if type(ticks)!=int or not 0<=ticks<=0xffffffffffffffff:return None
        elif ticks is not None:return None
    return {"mode":"memory_ledger","allocator_ordinal":ordinal,**c,"live_allocations":live,"observed_current_requested_bytes":current,"observed_peak_requested_bytes":peak,"longest_completed_tsc_ticks":ticks}

def clean_memory_trace(sample):
    from .memory_event_trace import CAPACITY
    if not isinstance(sample,dict) or sample.get("mode")!="memory_trace":return None
    keys=("events","allocation_returns","null_returns","release_returns","matched_releases","unmatched_releases","duplicate_allocations")
    if any(type(sample.get(k))!=int or not 0<=sample[k]<=CAPACITY for k in keys):return None
    c={k:sample[k] for k in keys}
    overflow=sample.get("overflow");ordinal=sample.get("allocator_ordinal")
    if type(overflow)!=bool or type(ordinal)!=int or ordinal not in (14,15,165,166):return None
    if (overflow and c["events"]!=CAPACITY) or c["events"]!=c["allocation_returns"]+c["release_returns"] or c["release_returns"]!=c["matched_releases"]+c["unmatched_releases"] or c["null_returns"]+c["duplicate_allocations"]>c["allocation_returns"] or c["matched_releases"]>c["allocation_returns"]-c["null_returns"]-c["duplicate_allocations"]:return None
    current=sample.get("observed_current_requested_bytes");peak=sample.get("observed_peak_requested_bytes")
    if overflow or c["unmatched_releases"] or c["duplicate_allocations"]:
        if current is not None or peak is not None:return None
    elif type(current)!=int or type(peak)!=int or not 0<=current<=peak<=CAPACITY*0xffffffff:return None
    return {"mode":"memory_trace","allocator_ordinal":ordinal,"overflow":overflow,**c,"observed_current_requested_bytes":current,"observed_peak_requested_bytes":peak}

def clean_arena_multi(sample):
    from .arena_multi import MAX_WRITERS
    if not isinstance(sample,dict) or sample.get("mode")!="arena_multi":return None
    core=clean_arena_highwater({**sample,"mode":"arena_highwater"})
    if core is None:return None
    n,counts,seen=(sample.get(k) for k in ("writer_count","writer_observations","observed_writers"))
    if type(n)!=int or not 2<=n<=MAX_WRITERS or not isinstance(counts,list) or len(counts)!=n or any(type(v)!=int or not 0<=v<=0xffffffff for v in counts):return None
    if sum(counts)!=core["observations"] or type(seen)!=int or seen!=sum(v>0 for v in counts):return None
    return {**core,"mode":"arena_multi","writer_count":n,"writer_observations":list(counts),"observed_writers":seen}

def clean_arena_highwater(sample):
    from .arena_capacity import MAX_CAPACITY
    from .arena_highwater import FAULT_MASK
    if not isinstance(sample,dict) or sample.get("mode")!="arena_highwater":return None
    cap,n,fault=(sample.get(k) for k in ("capacity_bytes","observations","fault_flags"))
    if any(type(v)!=int for v in (cap,n,fault)) or not 1<=cap<=MAX_CAPACITY or not 0<=n<=0xffffffff or not 0<=fault<=FAULT_MASK:return None
    peak,remaining=(sample.get(k) for k in ("peak_observed_bytes","minimum_observed_remaining_bytes"))
    if fault or not n:
        if peak is not None or remaining is not None:return None
    elif type(peak)!=int or type(remaining)!=int or not 0<=peak<=cap or remaining!=cap-peak:return None
    return {"mode":"arena_highwater","capacity_bytes":cap,"observations":n,"fault_flags":fault,"peak_observed_bytes":peak,"minimum_observed_remaining_bytes":remaining}

def clean_arena_usage(sample):
    from .arena_sampler import MAX_SAMPLES
    from .arena_capacity import MAX_CAPACITY
    if not isinstance(sample,dict) or sample.get("mode")!="arena_usage":return None
    keys=("arena_rank","capacity_bytes","attempted_samples","valid_samples","skipped_samples","cursor_decreases","current_observed_bytes","peak_observed_bytes","minimum_observed_remaining_bytes")
    if any(type(sample.get(k))!=int for k in keys):return None
    c={k:sample[k] for k in keys}
    if not 1<=c["arena_rank"]<=128 or not 1<=c["capacity_bytes"]<=MAX_CAPACITY or not 1<=c["valid_samples"]<=c["attempted_samples"]<=MAX_SAMPLES:return None
    if c["skipped_samples"]!=c["attempted_samples"]-c["valid_samples"] or not 0<=c["cursor_decreases"]<c["valid_samples"]:return None
    if not 0<=c["current_observed_bytes"]<=c["peak_observed_bytes"]<=c["capacity_bytes"] or c["minimum_observed_remaining_bytes"]!=c["capacity_bytes"]-c["peak_observed_bytes"]:return None
    if any(type(sample.get(k))!=bool for k in ("scan_truncated","stopped_early")):return None
    return {"mode":"arena_usage",**c,"scan_truncated":sample["scan_truncated"],"stopped_early":sample["stopped_early"]}

def _scope_matches_report(report,sample):
    """Do not publish local relative paths; bind scope to sealed report identity."""
    expected=report.get("configuration_identity")
    scope=sample.get("debug_configuration")
    if expected is None:return scope is None
    if scope is None:return False
    from .debug_configuration import clean
    s=clean(scope,report.get("patched_sha256"))
    return bool(s and s["source_sha256"]==report.get("source_sha256") and
        expected=={"ini_sha256":s["ini_sha256"],"ini_name":s["ini_name"],
                   "relative_xbe_sha256":sha256(s["relative_xbe"].casefold().encode("utf-8")).hexdigest()})


def bind_configuration(report,descriptor,relative_xbe):
    from .patch_config import section
    from .ini_editor import NAME
    if not hashval(descriptor.get("sha256")) or not NAME.fullmatch(str(descriptor.get("name",""))):
        raise ValueError("Invalid sealed configuration identity")
    section(relative_xbe,report.get("source_sha256"))
    report["configuration_identity"]={"ini_sha256":descriptor["sha256"],"ini_name":descriptor["name"],
        "relative_xbe_sha256":sha256(relative_xbe.casefold().encode("utf-8")).hexdigest()}


def add_memory_checkpoints(report,profile):
    from .memory_checkpoints import clean_profile
    cleaned=clean_profile(profile,report.get("patched_sha256"))
    if cleaned is None:return False
    # Shared report v1 has no trusted configuration identity. Keep scoped
    # captures local rather than dropping scope or publishing them as XBE-only.
    if not _scope_matches_report(report,cleaned):return False
    if "debug_configuration" in cleaned:
        cleaned={k:v for k,v in cleaned.items() if k!="debug_configuration"}
    report["memory_checkpoints"]=cleaned
    return True

def add_probe_sample(report,sample):
    if not isinstance(sample,dict) or sample.get("schema")!="xbetune-stage-sample-v1" or sample.get("patched_sha256")!=report.get("patched_sha256"):return False
    if not _scope_matches_report(report,sample):return False
    mode=sample.get("mode")
    if mode=="frame_timing":
        from .frame_timing_probe import clean
        if sample.get("source_sha256")!=report.get("source_sha256"):return False
        result=clean(sample)
        if result is None:return False
        report["stage_probe"]=result
        return True
    if mode=="visibility_query":
        from .visibility_query_probe import clean
        if sample.get("source_sha256")!=report.get("source_sha256"):return False
        result=clean(sample)
        if result is None:return False
        report["stage_probe"]=result
        return True
    if mode=="frame_lifecycle":
        from .frame_lifecycle_probe import clean
        if sample.get("source_sha256")!=report.get("source_sha256"):return False
        result=clean(sample)
        if result is None:return False
        report["stage_probe"]=result
        return True
    if mode in ("surface_lifetime","surface_ledger"):
        from .surface_lifetime import clean
        if mode=="surface_ledger":
            from .surface_ledger import clean
        if sample.get("source_sha256")!=report.get("source_sha256"):return False
        result=clean(sample)
        if result is None:return False
        report["stage_probe"]=result
        return True
    if mode=="fmv_resource_trace":
        from .fmv_resource_trace import clean
        if sample.get("source_sha256")!=report.get("source_sha256"):return False
        result=clean(sample)
        if result is None:return False
        report["stage_probe"]=result
        return True
    if mode=="fmv_combined_observation":
        from .fmv_combined_observation import clean
        if sample.get("source_sha256")!=report.get("source_sha256"):return False
        result=clean(sample)
        if result is None:return False
        report["stage_probe"]=result
        return True
    if mode=="surface_observation":
        from .surface_runtime_probe import clean
        if sample.get("source_sha256")!=report.get("source_sha256"):return False
        result=clean(sample)
        if result is None:return False
        report["stage_probe"]=result
        return True
    if mode not in ("counter","return","allocation","memory_pair","memory_trace","memory_ledger","allocation_pressure","allocation_order_trace","reservation_outcome","arena_usage","arena_highwater","arena_multi"):return False
    if mode=="reservation_outcome":
        from .reservation_probe import clean
        result=clean(sample)
        if result is None:return False
        report["stage_probe"]=result
        return True
    if mode=="allocation_order_trace":
        from .allocation_order_probe import clean
        result=clean(sample)
        if result is None:return False
        report["stage_probe"]=result
        return True
    if mode=="arena_multi":
        multi=clean_arena_multi(sample)
        if multi is None:return False
        report["stage_probe"]=multi
        return True
    if mode=="arena_highwater":
        result=clean_arena_highwater(sample)
        if result is None:return False
        report["stage_probe"]=result
        return True
    if mode=="arena_usage":
        arena=clean_arena_usage(sample)
        if arena is None:return False
        report["stage_probe"]=arena
        return True
    if mode=="allocation_pressure":
        pressure=clean_allocation_pressure(sample)
        if pressure is None:return False
        report["stage_probe"]=pressure
        return True
    if mode=="memory_ledger":
        ledger=clean_memory_ledger(sample)
        if ledger is None:return False
        report["stage_probe"]=ledger
        return True
    if mode=="memory_trace":
        trace=clean_memory_trace(sample)
        if trace is None:return False
        report["stage_probe"]=trace
        return True
    from .failure_diagnosis import clean_counts
    counts=clean_counts(sample)
    if counts is None:return False
    report["stage_probe"]=counts
    return True


