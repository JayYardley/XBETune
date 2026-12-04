"""One evidence-gated allocation ordering experiment, not a general optimizer.

Only two adjacent exact immediate ordinal-165 requests and distinct EAX
stores are supported. The later request executes first, but its result
is published second. Extra stack use, allocator side effects and unknown
asynchronous consumers remain risks. Never promote without a new test.
"""
import json,struct,shutil,tempfile
from pathlib import Path
from . import auto_pipeline as A,reports as R,allocation_dependencies as D,allocation_consumers as C
from .allocation_order_probe import clean
from .diagnostic_retest import Retest,eligible as can_diagnose
from .failure_diagnosis import matched_retest
from .runtime_graphics import _rel32,checked_session
from .engine_experiments import storage_check
from .engine_discovery import PlacementIndex
from .analysis import Analyzer
from .patch import Recipe,PatchError

STAGE="allocation-order-720p"
def eligible(s):
    history=s.get("history",[])
    return (can_diagnose(s) and s.get("current") is None and s.get("hardware",{}).get("ram_mb") in (64,128)
            and s.get("hardware",{}).get("cable")=="component"
            and len(history)-1<A.MAX_TESTS and not any(v.get("stage")==STAGE for v in history)
            and history[-1].get("sha256") in s.get("diagnostic_links",{}))

def evidence(sample,ram):
    v=clean(sample)
    if not v or v["overflow"] or not v.get("release_tracking") or not v.get("lifetime_valid") or v["entry_counts"]!=[1,1] or v["return_counts"]!=[1,1] or v["null_counts"]!=[0,1]:raise PatchError("Requires one complete earlier success and later null-return trace with valid lifetime tracking")
    rows=v["events"]
    if len(rows)<4 or [(r["site"],r["event"]) for r in rows[:4]]!=[(1,"entry"),(1,"return"),(2,"entry"),(2,"return")]:raise PatchError("Observed allocation order differs")
    first,later=rows[0]["requested_bytes"],rows[2]["requested_bytes"]
    pressure=v.get("failure_pressure") or {};stats=pressure.get("statistics") or {}
    if not 0<first<later or v["first_site_live_at_later_failures"]!=[first] or pressure.get("event_index")!=3 or stats.get("allocator_ordinal")!=165 or stats.get("classification")!="aggregate_sufficient_cause_unknown" or stats.get("total_pages")!=ram*256:raise PatchError("No matched aggregate-sufficient contiguous failure on the confirmed RAM configuration")
    return first,later

def build(x,res,first,later,sizes,cave=None):
    rows,limited=D.audit(x,res)
    matches=[r for r in rows if (r.earlier,r.later)==(first,later) and r.status=="local_independent_blocks" and r.larger_later]
    if limited or len(matches)!=1:raise PatchError("No unique complete local ordering lead")
    row=matches[0]
    consumers,limited=C.scan(x,res,[row])
    if limited:raise PatchError("Consumer audit incomplete")
    for slot,store in zip(row.slots,row.stores):
        refs=consumers.get(slot,[])
        if [v.address for v in refs if v.kind=="expected_store"]!=[store] or any(v.kind not in ("expected_store","read_null_branch","read_null_check","read_dereference","read_leaf_dereference","read_release") for v in refs):raise PatchError("Additional writer, pointer escape or unresolved consumer")
    start=first-5;end=later+11
    old=x.read_va(start,end-start)
    # exact 16-byte PUSH imm32 / CALL [thunk] / MOV [abs],EAX blocks
    if later-first!=16 or not old or len(old)!=32:raise PatchError("Unsupported adjacent block length")
    blocks=(old[:16],old[16:])
    slots=[]
    for block,slot,size in zip(blocks,row.slots,sizes):
        if block[:1]!=b"\x68" or block[5:7]!=b"\xff\x15" or block[11:12]!=b"\xa3" or struct.unpack_from("<I",block,1)[0]!=size or struct.unpack_from("<I",block,12)[0]!=slot:raise PatchError("Exact allocation block differs from diagnostic")
        thunk=struct.unpack_from("<I",block,7)[0]
        if x.kernel_imports.get(thunk)!=165:raise PatchError("Only exact ordinal 165 supported")
        slots.append(thunk)
    if slots[0]!=slots[1]:raise PatchError("Allocator thunk differs")
    # Refuse all indexed interior targets, including direct call destinations.
    destinations={t for f in res.funcs.values() for _,t in getattr(f,"calls",())}
    if any(start<v<end for v in destinations|set(res.branch_destinations)|set(res.xrefs)):raise PatchError("Alternate entry into moved code")
    sec=x.section_of_va(start)
    if not sec or not sec.executable or not sec.flags&2 or end>sec.vaddr+min(sec.vsize,sec.raw_size):raise PatchError("Unsupported code section")
    # Later allocation first; preserve its complete post-call register and
    # flags state across earlier allocation; publish original A then B.
    body=blocks[1][:11]+b"\x9c\x60"+blocks[0]+b"\x61\x9d"+blocks[1][11:]
    n=len(body)+5
    avoid=[(start,end)]+[(v,v+4) for v in (*row.slots,*slots)]
    if cave is None:
        found=PlacementIndex(res).find(n,executable=True,exclude=avoid,limit=1)
        if not found:raise PatchError("No verified executable padding for ordering experiment")
        cave=found[0]
    if any(cave<b and a<cave+n for a,b in avoid):raise PatchError("Reorder code overlaps allocation or pointer storage")
    pad=storage_check(x,res,cave,n,exec=True)
    sec=x.section_of_va(cave)
    if not sec or not sec.flags&2:raise PatchError("Reorder code must be preloaded")
    body+=b"\xe9"+_rel32(cave+len(body),end)
    redirect=b"\xe9"+_rel32(start,cave)+b"\x90"*(len(old)-5)
    key="allocation-reorder-"+str(first)
    return [Recipe(key+"-code","Larger contiguous request first; retain result publication order",cave,pad,body,category="allocation ordering",group=key,depends_on=[key+"-redirect"]),
            Recipe(key+"-redirect","Redirect exact adjacent allocations",start,old,redirect,category="allocation ordering",group=key,depends_on=[key+"-code"])]

def promote(folder,s,packer="",converter="",report_dir=None,*,reviewed=False,progress=lambda t:None,stopped=lambda:False):
    if reviewed is not True or not eligible(s):raise PatchError("Requires reviewed eligible failed HD session")
    folder=Path(folder).resolve()
    h=s["history"][-1];link=s["diagnostic_links"][h["sha256"]]
    records=A.session_reports(s,report_dir)
    reports={r["report_id"]:r for r in records}
    report=reports.get(link["report_id"]);prior=reports.get(h["report_id"])
    if not matched_retest(report,h,prior,s) or report.get("diagnostic_mode")!="allocation_order_trace":raise PatchError("Missing matching local diagnostic result")
    sizes=evidence(report.get("stage_probe"),s["hardware"]["ram_mb"])
    progress("Reproducing the failed parent and diagnostic…")
    retest=Retest(folder,s,packer,converter)
    retest.verify_local()
    d=retest.d
    if d.get("patched_sha256")!=report["patched_sha256"] or d.get("ordinal")!=165 or d.get("later_ordinal")!=165 or "release" not in d or "stats_slot" not in d or retest.parent_manifest.get("target_resolution")!=[1280,720]:raise PatchError("Diagnostic descriptor or HD target differs")
    with A.source_game(s["source"],packer,converter) as (x,media):
        A.checked_source(s,x)
        progress("Auditing allocation consumers and preparing isolated ordering edit…")
        res=Analyzer(retest.parent,learn=False,cancel=stopped).run()
        edits=build(retest.parent,res,d["call"],d["later"],sizes)
        originals=[Recipe("parent-"+str(i),"Reproduce failed graphics edit",va,x.read_va(va,len(raw)),raw,category="tested graphics parent") for i,(va,raw) in enumerate(retest.spans)]
        if any(r.va<p.va+len(p.new) and p.va<r.va+len(r.new) for r in edits for p in originals):raise PatchError("Ordering overlaps parent edits")
        trial=checked_session(x,originals+edits)
        if trial.xbe.sha256()!=checked_session(retest.parent,edits).xbe.sha256():raise PatchError("Independent reconstruction differs")
        sha=trial.xbe.sha256();key="plan:"+R.plan_hash(originals+edits)
        if stopped() or any(v.get("sha256")==sha for v in s["history"]):raise PatchError("Cancelled or duplicate experiment")
        meta={"schema":"xbetune-lab-v1","stage":STAGE,"stage_title":"Experimental HD allocation ordering","source_sha256":x.sha256(),"patched_sha256":sha,"plan_sha256":key[5:],"target_resolution":[1280,720],"output_filename":"default.xbe","ram_mb":s["hardware"]["ram_mb"],"av_cable":"component","quality":"UNVERIFIED","patch_ids":[v.id for v in originals+edits],"warnings":["Experimental request order only; unchanged total requested memory. No proven fragmentation or compatibility benefit."],"tests":[],"allocation_order_evidence":{"parent_sha256":h["sha256"],"diagnostic_sha256":d["patched_sha256"],"diagnostic_report_id":report["report_id"],"request_bytes":list(sizes)}}
        directory=Path(tempfile.mkdtemp(prefix="test-",dir=folder));out=directory/"default.xbe"
        try:
            with out.open("xb") as f:f.write(trial.xbe.data)
            for suffix,data in ((".xbetune-patch.json",trial.journal()),(".xbetune-lab.json",meta)):
                with Path(str(out)+suffix).open("x",encoding="utf-8") as f:json.dump(data,f,indent=2)
            if A.digest(out)!=sha or stopped():raise PatchError("Export changed or cancelled")
        except Exception:
            shutil.rmtree(directory);raise
        s["current"]={"directory":directory.name,"key":key,"sha256":sha,"title":meta["stage_title"],"author":"XBETune","disc":"","media_pending":bool(media),"media_note":"Separate uninstrumented ordering test. Check startup, menus, gameplay, level transitions and cinematics. Stop on the first failure; do not replace the original."}
        s["phase"]="test";s["message"]="";A.save(folder,s)
        if media:A.prepare_media(folder,s,media,out,meta,packer,progress,stopped)
        return s,None
