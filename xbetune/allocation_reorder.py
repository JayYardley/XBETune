"""One evidence-gated allocation ordering experiment, not a general optimizer.

Only two adjacent or narrowly separated exact immediate requests of the same supported
contiguous allocator family and distinct EAX stores are supported.
Explicit constraints must match and fit the confirmed physical RAM. The later request executes first, but its result
is published second. Extra stack use, allocator side effects and unknown
asynchronous consumers remain risks. Never promote without a new test.
"""
import json,struct,shutil,tempfile
from pathlib import Path
from . import auto_pipeline as A,reports as R,allocation_dependencies as D,allocation_consumers as C
from .allocation_order_probe import clean
from .diagnostic_retest import Retest,eligible as can_diagnose
from .failure_diagnosis import matched_retest
from .runtime_graphics import Code,_rel32,checked_session
from .disasm import disasm
from .engine_experiments import storage_check
from .engine_discovery import PlacementIndex
from .analysis import Analyzer
from .patch import Recipe,PatchError

STAGE="allocation-order-720p"
RECOVERY_STAGE="allocation-order-recovery-720p"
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
    if not 0<first<later or v["first_site_live_at_later_failures"]!=[first] or pressure.get("event_index")!=3 or stats.get("allocator_ordinal") not in (165,166) or stats.get("classification")!="aggregate_sufficient_cause_unknown" or stats.get("total_pages")!=ram*256:raise PatchError("No matched aggregate-sufficient contiguous failure on the confirmed RAM configuration")
    if stats["allocator_ordinal"]==166 and stats.get("constraint_class")!="window_not_disproven":raise PatchError("Explicit request constraints are invalid")
    return first,later

def block(x,res,call,store,slot,size,ordinal):
    """Decode exact immediate pushes, absolute import CALL and EAX store."""
    ins=res.disasm_function(call)
    index=next((i for i,r in enumerate(ins) if r[0]==call),None)
    n={165:1,166:5}.get(ordinal)
    if n is None or index is None or index<n or index+1>=len(ins):raise PatchError("Missing exact allocation instructions")
    seq=ins[index-n:index+2]
    if any(a[0]+a[1]!=b[0] for a,b in zip(seq,seq[1:])) or seq[-1][0]!=store:raise PatchError("Non-contiguous allocation block")
    args=[]
    for va,length,m,_ in seq[:-2]:
        raw=x.read_va(va,length)
        if m!="push" or not raw:raise PatchError("Non-immediate allocation argument")
        if length==5 and raw[0]==0x68:args.append(struct.unpack_from("<I",raw,1)[0])
        elif length==2 and raw[0]==0x6a:args.append(struct.unpack_from("<b",raw,1)[0]&0xffffffff)
        else:raise PatchError("Unsupported allocation argument encoding")
    args=tuple(reversed(args))
    if args[0]!=size:raise PatchError("Allocation request differs from diagnostic")
    raw=x.read_va(call,6)
    if seq[-2][1:3]!=(6,"call") or not raw or raw[:2]!=b"\xff\x15":raise PatchError("Unsupported allocator call")
    thunk=struct.unpack_from("<I",raw,2)[0]
    if x.kernel_imports.get(thunk)!=ordinal or seq[-1][1:3]!=(5,"mov") or x.read_va(store,5)!=b"\xa3"+struct.pack("<I",slot):raise PatchError("Allocator or exact result store differs")
    start=seq[0][0];end=store+5
    return start,end,x.read_va(start,end-start),thunk,args

def check_constraints(args,ram,statistics):
    """Require identical explicit bounds, alignment and protection.
    Packing two rounded requests in the clipped window is an arithmetic
    prerequisite, never a claim about actual free runs.
    """
    a,b=args
    if len(a)!=5 or len(b)!=5 or a[1:]!=b[1:]:raise PatchError("Explicit allocation constraints differ")
    _,low,high,alignment,protect=b
    if ram not in (64,128) or low>high or alignment>0x80000000 or (alignment and alignment&(alignment-1)):raise PatchError("Unsupported physical allocation constraints")
    if not isinstance(statistics,dict) or statistics.get("allocator_ordinal")!=166 or statistics.get("physical_window_bytes")!=high-low+1 or statistics.get("alignment_bytes")!=alignment or statistics.get("constraint_class")!="window_not_disproven":raise PatchError("Explicit request constraints differ from recorded evidence")
    align=max(4096,alignment)
    first=(low+align-1)//align*align
    upper=min(ram*1048576,(high+1)//4096*4096)
    sizes=[(v[0]+4095)//4096*4096 for v in args]
    for leading,trailing in (sizes,sizes[::-1]):
        second=(first+leading+align-1)//align*align
        if second+trailing>upper:raise PatchError("Combined rounded requests cannot fit the clipped aligned physical window")

def guarded_blob(cave,end,a,b,gap=b"",*,storage=None,release_slot=None):
    """Attempt B first. Null B restores entry state and executes original A,B.
    A successful B is retained on the stack, with no duplicate B request.
    The original entry GPRs/flags are restored before A on both paths.
    On success the final state is the saved B return GPRs/flags; the original
    publication order is A, initialization gap, B. Extra stack use and
    effects of the failed early kernel call still require real testing.
    """
    from .reservation_probe import inc,result_count
    c=Code(cave)
    inc(c,storage,"entered")
    # Entry frame: PUSHFD + PUSHAD (36 bytes).
    c.emit(b"\x9c\x60"+b[:-5])
    # Preserve B flags across the null test.
    c.emit(b"\x9c\x85\xc0");c.jump(b"\x0f\x84","fallback")
    c.emit(b"\x9d");inc(c,storage,"early_success");c.emit(b"\x9c\x60")
    # Two 36-byte frames: B at ESP, entry at ESP+36.
    # Copy entry frame in reverse DWORD order. Each push moves ESP down
    # four bytes, so the source remains ESP+68 for all nine pushes.
    c.emit(b"\xff\x74\x24\x44"*9+b"\x61\x9d")
    c.emit(a[:-5]);result_count(c,storage,"reserved_a")
    if release_slot is not None:
        # Nothing has been published yet. If A failed, release exactly the
        # saved successful B result (PUSHAD frame EAX at ESP+28).
        # B's saved flags are no longer needed on this recovery path.
        c.emit(b"\x9c\x85\xc0");c.jump(b"\x0f\x84","starved")
        c.emit(b"\x9d")
    c.emit(a[-5:]+gap)
    # Restore B's post-call state and discard entry frame without touching
    # EFLAGS. Publish B only after the original A store and gap.
    c.emit(b"\x61\x9d\x8d\x64\x24\x24"+b[-5:])
    inc(c,storage,"completed_reserved")
    c.emit(b"\xe9"+_rel32(cave+len(c.data),end))
    if release_slot is not None:
        c.label("starved")
        c.emit(b"\x8d\x64\x24\x04")
        inc(c,storage,"release_attempted")
        c.emit(b"\xff\x74\x24\x1c\xff\x15"+struct.pack("<I",release_slot))
        inc(c,storage,"release_returned")
        # Discard B frame; restore entry state before the single fallback.
        c.emit(b"\x8d\x64\x24\x24\x61\x9d")
        c.jump(b"\xe9","original")
    c.label("fallback")
    # Drop B flags, restore entry GPRs/flags, then replay exact original.
    c.emit(b"\x8d\x64\x24\x04\x61\x9d")
    inc(c,storage,"early_null")
    if release_slot is not None:c.label("original")
    c.emit(a[:-5]);result_count(c,storage,"fallback_a");c.emit(a[-5:]+gap+b[:-5])
    result_count(c,storage,"fallback_b");c.emit(b[-5:]);inc(c,storage,"completed_fallback")
    c.emit(b"\xe9"+_rel32(cave+len(c.data),end))
    return c.finish()

def journal_parts(cave,pad,payload):
    """Split generated code at decoded instruction boundaries, <=64 bytes.
    The entire range is verified as a single unused span before splitting.
    All pieces are one atomic patch group with the entry redirect.
    """
    ins=disasm(payload,cave);cursor=cave;start=cave;out=[]
    for va,n,m,_ in ins:
        if va!=cursor or n<=0 or m in (".byte","db") or n>64:raise PatchError("Invalid generated ordering instructions")
        if va+n-start>64:
            a=start-cave;b=va-cave
            out.append((start,pad[a:b],payload[a:b]));start=va
        cursor=va+n
    if cursor!=cave+len(payload):raise PatchError("Generated ordering code was not fully decoded")
    a=start-cave
    if a<len(payload):out.append((start,pad[a:],payload[a:]))
    if not out or len(out)>12:raise PatchError("Ordering journal exceeds supported replay limit")
    return out

def build(x,res,first,later,sizes,cave=None,*,ordinal=165,ram=None,statistics=None,observe=False,storage=None,details=None,recover_starvation=False):
    rows,limited=D.audit(x,res)
    matches=[r for r in rows if (r.earlier,r.later)==(first,later) and r.status in D.SUPPORTED and r.larger_later]
    if limited or len(matches)!=1:raise PatchError("No unique complete local ordering lead")
    row=matches[0]
    consumers,limited=C.scan(x,res,[row])
    if limited:raise PatchError("Consumer audit incomplete")
    for slot,store in zip(row.slots,row.stores):
        refs=consumers.get(slot,[])
        if [v.address for v in refs if v.kind=="expected_store"]!=[store] or any(v.kind not in ("expected_store","read_null_branch","read_null_check","read_dereference","read_leaf_dereference","read_release") for v in refs):raise PatchError("Additional writer, pointer escape or unresolved consumer")
    if ordinal not in (165,166) or len(sizes)!=2 or not 0<sizes[0]<sizes[1]:raise PatchError("Unsupported request sizes or allocator")
    # Both calls must belong to the same exact discovered function.
    owners=[f for f in res.funcs.values() if any(va==first for va,_,_ in f.kernel_calls) and any(va==later for va,_,_ in f.kernel_calls)]
    if len(owners)!=1:raise PatchError("Allocation function identity unresolved")
    a=block(x,res,first,row.stores[0],row.slots[0],sizes[0],ordinal)
    b=block(x,res,later,row.stores[1],row.slots[1],sizes[1],ordinal)
    start,end=a[0],b[1];blocks=(a[2],b[2]);slots=(a[3],b[3])
    if a[1]>b[0] or not all(blocks) or slots[0]!=slots[1]:raise PatchError("Allocator blocks overlap or thunk differs")
    gap=x.read_va(a[1],b[0]-a[1]) if a[1]<b[0] else b""
    gap_slots=()
    if a[1]<b[0]:
        gap_slots=D.initialization_gap(x,res.disasm_function(first),a[1],b[0],row.slots,res.branch_destinations)
        if ordinal!=165 or row.status!="local_initialization_gap" or not gap_slots or gap_slots!=row.gap_slots or gap is None:raise PatchError("Unsupported or changed initialization gap")
    elif row.status!="local_independent_blocks":raise PatchError("Initialization gap disappeared")
    old=x.read_va(start,end-start)
    if old!=blocks[0]+gap+blocks[1]:raise PatchError("Allocation bytes changed")
    if ordinal==166:check_constraints((a[4],b[4]),ram,statistics)
    if ram is not None and (ram not in (64,128) or sum((v+4095)//4096*4096 for v in sizes)>ram*1048576):raise PatchError("Combined requests exceed confirmed RAM")
    # Refuse all indexed interior targets, including direct call destinations.
    destinations={t for f in res.funcs.values() for _,t in getattr(f,"calls",())}
    if any(start<v<end for v in destinations|set(res.branch_destinations)|set(res.xrefs)):raise PatchError("Alternate entry into moved code")
    sec=x.section_of_va(start)
    if not sec or not sec.executable or not sec.flags&2 or end>sec.vaddr+min(sec.vsize,sec.raw_size):raise PatchError("Unsupported code section")
    # Guarded early reservation: preserve exact entry state and retry
    # original sequence on a null early return. No persistent pointer cache.
    # Original code remains one replayable journal span.
    if len(old)>64:raise PatchError("Original ordering span exceeds replayable journal size")
    from .reservation_probe import sample_bytes
    release_slot=None
    if recover_starvation:
        free=[v for v,o in x.kernel_imports.items() if o==171]
        if len(free)!=1:raise PatchError("Recovery requires one existing contiguous release import")
        release_slot=free[0]
        free_sec=x.section_of_va(release_slot)
        if not free_sec or not free_sec.flags&2 or release_slot%4 or x.read_va(release_slot,4) is None:raise PatchError("Release import must be preloaded and file backed")
    SAMPLE_BYTES=sample_bytes(recover_starvation)
    if not observe and storage is not None:raise PatchError("Unexpected observation storage")
    n=len(guarded_blob(start,end,*blocks,gap,storage=0x10000 if observe else None,release_slot=release_slot))
    occupied_slots=(*row.slots,*slots,*gap_slots)+((release_slot,) if release_slot is not None else ())
    avoid=[(start,end)]+[(v,v+4) for v in occupied_slots]
    if storage is not None:avoid.append((storage,storage+SAMPLE_BYTES))
    if cave is None:
        found=PlacementIndex(res).find(n,executable=True,exclude=avoid,limit=1)
        if not found:raise PatchError("No verified executable padding for ordering experiment")
        cave=found[0]
    if any(cave<b and a<cave+n for a,b in avoid):raise PatchError("Reorder code overlaps allocation or pointer storage")
    pad=storage_check(x,res,cave,n,exec=True)
    if observe:
        if storage is None:
            found=PlacementIndex(res).find(SAMPLE_BYTES,writable=True,exclude=avoid+[(cave,cave+n)],limit=1)
            if not found:raise PatchError("No verified observation storage")
            storage=found[0]
        if storage%4 or any(storage<b and a<storage+SAMPLE_BYTES for a,b in [(start,end),(cave,cave+n)]+[(v,v+4) for v in occupied_slots]):raise PatchError("Observation storage overlaps ordering code or data")
        storage_check(x,res,storage,SAMPLE_BYTES,write=True)
        sec=x.section_of_va(storage)
        if not sec or not sec.flags&2 or sec.executable:raise PatchError("Observation storage must be preloaded writable data")
    sec=x.section_of_va(cave)
    if not sec or not sec.flags&2:raise PatchError("Reorder code must be preloaded")
    body=guarded_blob(cave,end,*blocks,gap,storage=storage,release_slot=release_slot)
    if details is not None:
        details.update(call=start,cave=cave,storage=storage,ordinal=ordinal,first_block=blocks[0].hex(),later_block=blocks[1].hex(),gap=gap.hex())
        if release_slot is not None:details["release_slot"]=release_slot
    if len(body)!=n:raise PatchError("Ordering placement size changed")
    redirect=b"\xe9"+_rel32(start,cave)+b"\x90"*(len(old)-5)
    key="allocation-reorder-"+str(first)
    parts=[("code-"+str(i),va,expected,new) for i,(va,expected,new) in enumerate(journal_parts(cave,pad,body))]
    parts.append(("redirect",start,old,redirect))
    description="Guarded earlier allocation; release unpublished reservation on starvation" if recover_starvation else "Guarded earlier allocation; fallback to original sequence on null"
    return [Recipe(key+"-"+name,description,va,expected,new,category="allocation ordering",group=key,depends_on=[key+"-"+other for other,*_ in parts if other!=name]) for name,va,expected,new in parts]

def verified_input(folder,s,packer,converter,report_dir,progress=lambda t:None,stopped=lambda:False):
    if not eligible(s):raise PatchError("Requires eligible failed HD session")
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
    if d.get("patched_sha256")!=report["patched_sha256"] or d.get("ordinal") not in (165,166) or d.get("later_ordinal")!=d.get("ordinal") or "release" not in d or "stats_slot" not in d or retest.parent_manifest.get("target_resolution")!=[1280,720]:raise PatchError("Diagnostic descriptor or HD target differs")
    progress("Auditing allocation consumers and preparing isolated ordering edit…")
    res=Analyzer(retest.parent,learn=False,cancel=stopped).run()
    statistics=clean(report["stage_probe"])["failure_pressure"]["statistics"]
    if statistics["allocator_ordinal"]!=d["later_ordinal"]:raise PatchError("Diagnostic allocator family differs")
    if stopped():raise PatchError("Cancelled")
    return retest,res,sizes,statistics,report

def promote(folder,s,packer="",converter="",report_dir=None,*,reviewed=False,progress=lambda t:None,stopped=lambda:False):
    if reviewed is not True:raise PatchError("Requires reviewed eligible failed HD session")
    folder=Path(folder).resolve();h=s["history"][-1]
    retest,res,sizes,statistics,report=verified_input(folder,s,packer,converter,report_dir,progress,stopped)
    d=retest.d
    with A.source_game(s["source"],packer,converter) as (x,media):
        A.checked_source(s,x)
        edits=build(retest.parent,res,d["call"],d["later"],sizes,ordinal=d["ordinal"],ram=s["hardware"]["ram_mb"],statistics=statistics)
        originals=[Recipe("parent-"+str(i),"Reproduce failed graphics edit",va,x.read_va(va,len(raw)),raw,category="tested graphics parent") for i,(va,raw) in enumerate(retest.spans)]
        if any(r.va<p.va+len(p.new) and p.va<r.va+len(r.new) for r in edits for p in originals):raise PatchError("Ordering overlaps parent edits")
        trial=checked_session(x,originals+edits)
        if trial.xbe.sha256()!=checked_session(retest.parent,edits).xbe.sha256():raise PatchError("Independent reconstruction differs")
        sha=trial.xbe.sha256();key="plan:"+R.plan_hash(originals+edits)
        if stopped() or any(v.get("sha256")==sha for v in s["history"]):raise PatchError("Cancelled or duplicate experiment")
        meta={"schema":"xbetune-lab-v1","stage":STAGE,"stage_title":"Experimental HD allocation ordering","source_sha256":x.sha256(),"patched_sha256":sha,"plan_sha256":key[5:],"target_resolution":[1280,720],"output_filename":"default.xbe","ram_mb":s["hardware"]["ram_mb"],"av_cable":"component","quality":"UNVERIFIED","patch_ids":[v.id for v in originals+edits],"warnings":["Experimental request order; a null early reservation retries the original sequence. Successful reservations are not duplicated. Extra stack use, kernel failure side effects and later allocation failures remain unverified."],"tests":[],"allocation_order_evidence":{"parent_sha256":h["sha256"],"diagnostic_sha256":d["patched_sha256"],"diagnostic_report_id":report["report_id"],"request_bytes":list(sizes),"allocator_ordinal":d["ordinal"],"crosses_initialization_gap":d["ordinal"]==165 and len(edits[-1].expected)>32,"null_reservation_fallback":True}}
        directory=Path(tempfile.mkdtemp(prefix="test-",dir=folder));out=directory/"default.xbe"
        try:
            with out.open("xb") as f:f.write(trial.xbe.data)
            for suffix,data in ((".xbetune-patch.json",trial.journal()),(".xbetune-lab.json",meta)):
                with Path(str(out)+suffix).open("x",encoding="utf-8") as f:json.dump(data,f,indent=2)
            if A.digest(out)!=sha or stopped():raise PatchError("Export changed or cancelled")
        except Exception:
            shutil.rmtree(directory);raise
        s["current"]={"directory":directory.name,"key":key,"sha256":sha,"title":meta["stage_title"],"author":"XBETune","disc":"","media_pending":bool(media),"media_note":"Separate uninstrumented ordering test. Restart from dashboard, watch the same startup and failure checkpoint, check picture and audio, navigate the menus, load the same save and play through a level transition or cinematic if reachable. Stop at the first failure; keep the original and back up saves."}
        s["phase"]="test";s["message"]="";A.save(folder,s)
        if media:A.prepare_media(folder,s,media,out,meta,packer,progress,stopped)
        return s,None
