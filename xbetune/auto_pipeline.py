"""Automatic, single-output test pipeline. All experiments start from original bytes."""
from pathlib import Path
from contextlib import contextmanager
from dataclasses import dataclass
import json,os,tempfile,uuid
from . import hd_catalog as hd,reports as R,test_lab as lab
from .xbe import Xbe,XbeError
from . import patch_config as C

SCHEMA="xbetune-auto-v1"
MAX_TESTS=12
from .revision import DEVELOPMENT_REVISION
PROFILE_FIELDS=("environment","ram_mb","cpu_mhz","encoder","cable","bios","region")

def profile_ready(h):
    return isinstance(h,dict) and all(k in h for k in PROFILE_FIELDS) and h["environment"] in ("original_xbox","xemu","unknown") and h["ram_mb"] in (None,64,128,256) and (h["cpu_mhz"] is None or type(h["cpu_mhz"])==int and 100<=h["cpu_mhz"]<=2000) and h["encoder"] in ("unknown","Conexant","Focus","Xcalibur") and h["cable"] in ("unknown","component","composite","s_video","hdmi") and h["bios"] in ("unknown","stock","Cerbios","Cerbios debug","other") and h["region"] in ("unknown","PAL","NTSC")
class PipelineError(ValueError):pass
def digest(path):return R.sha256(Path(path).read_bytes()).hexdigest()
def atomic(path,data):
    path=Path(path)
    fd,name=tempfile.mkstemp(prefix=".session-",dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(data,f,indent=2);f.flush();os.fsync(f.fileno())
        os.replace(name,path)
    finally:Path(name).unlink(missing_ok=True)

@contextmanager
def source_game(source,packer="",converter=""):
    p=Path(source).expanduser()
    if p.is_symlink():raise PipelineError("Choose the actual game, not a symbolic link.")
    p=p.resolve(strict=True)
    if p.is_file() and p.suffix.lower()==".xbe":
        # Selecting a loose XBE is not consent to copy all adjacent files.
        yield Xbe.load(str(p)),None
        return
    from .game_coverage import staged_game
    with staged_game(p,xdvdfs=packer or None,cci_converter=converter or None) as folder:
        files=[v for v in folder.iterdir() if v.name.lower()=="default.xbe" and v.is_file() and not v.is_symlink()]
        if len(files)!=1:raise PipelineError("The selected game must contain exactly one default.xbe.")
        yield Xbe.load(str(files[0])),folder

def save(folder,s):
    atomic(Path(folder)/"session.json",s)
    from .session_log import checkpoint
    checkpoint(folder,s)
def load(folder):
    p=Path(folder)/"session.json"
    if p.stat().st_size>2*1024*1024:raise PipelineError("Invalid session size")
    s=json.loads(p.read_text(encoding="utf-8"))
    if s.get("schema")!=SCHEMA or not R.hashval(s.get("source_sha256")) or s.get("phase") not in ("baseline","prepare","test","complete","blocked","exhausted"):raise PipelineError("Invalid testing session")
    return s

def create(root,source,hardware,packer="",converter=""):
    if not profile_ready(hardware):raise PipelineError("Confirm the target Xbox details before creating a test session.")
    root=Path(root).resolve()
    if Path(source).is_symlink():raise PipelineError("Choose the actual game, not a symbolic link.")
    p=Path(source).resolve(strict=True)
    original_dir=p if p.is_dir() else p.parent if p.suffix.lower()==".xbe" else None
    if original_dir and (root==original_dir or original_dir in root.parents):raise PipelineError("Test storage must be outside the original game folder.")
    root.mkdir(parents=True,exist_ok=True)
    with source_game(p,packer,converter) as (xbe,media):
        catalog=hd.load_catalog();match=hd.identify(bytes(xbe.data),catalog)
        if match and "1" in match.key:raise PipelineError("This is already patched. Select the original unmodified game.")
        if not match and hd.legacy(bytes(xbe.data),catalog):raise PipelineError("This is a known older patched executable. Select the original game.")
        identity=xbe.identity()
        s={"schema":SCHEMA,"id":uuid.uuid4().hex,"source":str(p),"source_sha256":xbe.sha256(),"title":identity.get("title_name") or p.name,
           "title_id":str(identity.get("title_id","")),"hardware":dict(hardware),"hardware_confirmed":True,"phase":"baseline","prerequisites_started":False,"history":[],"current":None,"reports":[],"message":"","target":[1280,720]}
    folder=root/s["id"];folder.mkdir();save(folder,s);return folder,s

def begin_analysis(folder,s,packer="",converter="",progress=lambda text:None,stopped=lambda:False):
    """Inspect the original without creating a patch or fabricating a boot result."""
    if s.get("phase")!="baseline" or not s.get("hardware_confirmed") or not profile_ready(s.get("hardware")):
        raise PipelineError("Confirm the target Xbox before beginning analysis.")
    progress("Checking original executable and game files…")
    if stopped():return s
    with source_game(s["source"],packer,converter) as (xbe,media):
        checked_source(s,xbe)
        from .game_scope import scope
        progress("Checking game executables and launch relationships…")
        inventory=scope(xbe,media)
        if stopped():return s
        atomic(Path(folder)/"executable-scope.json",inventory)
        s["executable_scope"]={"source_kind":inventory["source_kind"],"member_count":len(inventory["members"]),"missing_count":len(inventory["missing_targets"]),"multi_executable":inventory["multi_executable"],"warning":inventory["warning"]}
        s["prerequisites_started"]=True
        from .session_log import append
        append(folder,"initial_analysis_completed",source_sha256=s["source_sha256"],member_count=len(inventory["members"]))
        # Local workflow authorization, NOT an actual boot or gameplay report.
        # Keep the existing baseline gate compatible with all downstream stages.
        if not s.get("history"):
            s["history"]=[{"key":"baseline","outcome":"works","stage":"baseline","sha256":s["source_sha256"],"report_id":"","directory":"","evidence":"assumed_working","boot_verified":False}]
        if not confirmed_baseline(s):raise PipelineError("Original game baseline is invalid; start a new session.")
        if not baseline_observed(s):
            append(folder,"baseline_assumed",source_sha256=s["source_sha256"],boot_verified=False)
        s["phase"]="prepare"
        save(folder,s)
    return s

def checked_source(s,xbe):
    if xbe.sha256()!=s["source_sha256"]:raise PipelineError("The original executable has changed. Restore it before continuing.")

def current_manifest(folder,s):
    c=s.get("current")
    if not c:raise PipelineError("No test is awaiting a result.")
    if str(c.get("key","")).startswith("multi:"):
        from .multi_game import verify
        return verify(folder,s)
    directory=c["directory"]
    if Path(directory).name!=directory or not directory.startswith("test-"):raise PipelineError("Invalid test directory")
    p=Path(folder)/directory/"default.xbe";mp=Path(str(p)+".xbetune-lab.json")
    m=json.loads(mp.read_text(encoding="utf-8"))
    if m.get("schema")!="xbetune-lab-v1" or m.get("source_sha256")!=s["source_sha256"] or m.get("patched_sha256")!=c["sha256"] or digest(p)!=c["sha256"]:raise PipelineError("Test executable changed or does not belong to this session.")
    if c.get("configuration"):
        C.verify(p.parent,c["configuration"],[C.single_row(c["configuration_path"],m)])
    if m.get("stage")=="storage-expansion-control" or str(c.get("key","")).startswith("storage:"):
        from .storage_expansion import verify_output
        if m.get("stage")!="storage-expansion-control" or c.get("key")!="storage:"+m["patched_sha256"]:raise PipelineError("Invalid storage control identity")
        verify_output(p,m)
    if m.get("stage")=="testing-overlay-control" or str(c.get("key","")).startswith("overlay:"):
        from .overlay_checkout import verify
        if m.get("stage")!="testing-overlay-control":raise PipelineError("Invalid overlay test stage")
        verify(folder,s,p,m)
    if str(c.get("key","")).startswith("overlay-original:"):
        from .qualification import BASELINE_STAGE,BASELINE_KEY
        if m.get("stage")!=BASELINE_STAGE or m["patched_sha256"]!=s["source_sha256"] or c["key"]!=BASELINE_KEY+s["source_sha256"] or not confirmed_baseline(s):
            raise PipelineError("Invalid original diagnostic parent")
    if str(c.get("key","")).startswith(("overlay-storage:","overlay-hook:")):
        from .qualification import verify_control
        verify_control(folder,s,p,m)
    return p,m

def report(folder,s,report_dir,outcome,*,when="unknown",audio="unknown",signal="unknown",environment=None,symptom=None,overlay_visibility="unknown",launch_identity="not_checked"):
    if not s.get("hardware_confirmed") or not profile_ready(s.get("hardware")):raise PipelineError("Confirm target Xbox details before recording a result.")
    if outcome not in R.OUTCOMES or outcome in ("no_patch","unknown"):raise PipelineError("Choose a test result")
    phase=s["phase"]
    if phase=="baseline":
        if environment in ("original_xbox","xemu"):s["hardware"]["environment"]=environment
        m={"source_sha256":s["source_sha256"],"patched_sha256":s["source_sha256"],"stage":"baseline","target_resolution":[]}
        key="baseline"
    elif phase=="test":
        from .qualification import waiting
        if waiting(s):raise PipelineError("Finish diagnostic control preparation before recording a result.")
        _,m=current_manifest(folder,s);validate_test_media(folder,s);key=s["current"]["key"]
    else:raise PipelineError("No test is awaiting a result.")
    obs={"outcome":outcome,"environment":s["hardware"].get("environment","unknown"),"baseline":("yes" if baseline_observed(s) else "unknown") if phase=="test" else ("yes" if outcome=="works" else "no"),"when":when,"audio":audio,"signal":signal}
    if overlay_visibility not in ("visible","missing","unknown"):raise PipelineError("Invalid overlay visibility")
    obs["overlay_visibility"]=overlay_visibility
    if outcome=="black_screen":obs["video_displayed"]=False
    elif outcome=="works":obs.update(boots=True,video_displayed=True)
    if phase=="test":
        from .qualification import delivery_evidence
        obs["test_delivery"]=delivery_evidence(s["current"],s["hardware"])
        from .launch_identity import STATES
        if launch_identity not in STATES:raise PipelineError("Invalid launch evidence")
        if outcome=="works" and launch_identity in ("different_path","different_disk_bytes"):
            raise PipelineError("The running Xbox executable does not match this test. Launch the prepared test and try again.")
        obs["launch_identity"]=launch_identity
    from .gameplay_integrity import clean as clean_symptom
    if symptom is not None:
        if clean_symptom(symptom,outcome) is None:raise PipelineError("Invalid gameplay regression symptom")
        obs["gameplay_symptom"]=symptom
    from .session_log import append,manifest_summary
    append(folder,"test_observation",key=key,manifest=manifest_summary(m),observation=obs)
    if phase=="test" and m.get("stage")=="multi-executable-test":
        from .multi_game import record
        return record(folder,s,outcome,obs)
    if phase=="test" and m.get("stage") in ("diagnostic-overlay-storage-only","diagnostic-overlay-hook-only"):
        from .qualification import record_control
        return record_control(folder,s,report_dir,m,outcome,obs)
    if phase=="test" and m.get("stage")=="testing-overlay-control":
        from .overlay_checkout import record
        return record(folder,s,report_dir,m,outcome,obs)
    if phase=="test" and m.get("stage")=="original-mode-memory-optimization":
        from .prehd_optimization import record
        return record(folder,s,report_dir,m,obs)
    if phase=="test" and m.get("stage")=="storage-expansion-control":
        from .storage_control import record
        return record(folder,s,report_dir,m,outcome,obs)
    if phase=="test":
        from .fmv_retention import combined_outcome
        outcome=combined_outcome(s,m.get("stage"),outcome)
        obs["outcome"]=outcome
    r=R.manifest_report(m,obs,s["hardware"],{"title_id":s["title_id"]})
    if phase=="test":
        c=s["current"]
        from .overlay_status import for_report
        status=for_report(c,m,obs)
        if status:r["overlay_status"]=status
        if c.get("configuration"):
            C.verify(Path(folder)/c["directory"],c["configuration"])
            R.bind_configuration(r,c["configuration"],c["configuration_path"])
        probe=Path(folder)/s["current"]["directory"]/"default.xbe.xbetune-probe-sample.json"
        try:
            if probe.is_file() and probe.stat().st_size<16384:R.add_probe_sample(r,json.loads(probe.read_text(encoding="utf-8")))
        except (OSError,ValueError):pass
        profile=probe.with_name("default.xbe.xbetune-memory-checkpoints.json")
        try:
            if profile.is_file() and profile.stat().st_size<32768:R.add_memory_checkpoints(r,json.loads(profile.read_text(encoding="utf-8")))
        except (OSError,ValueError):pass
    # Stable ID makes retry after a crash idempotent.
    r["report_id"]=R.sha256((s["id"]+":"+key+":"+str(len(s["history"]))).encode()).hexdigest()[:32]
    dest=Path(report_dir)/ (r["report_id"]+".json")
    if dest.exists():
        prior=json.loads(dest.read_text(encoding="utf-8"))
        if not R.valid(prior) or prior.get("outcome")!=outcome or prior.get("patched_sha256")!=m["patched_sha256"] or prior.get("gameplay_symptom")!=r.get("gameplay_symptom") or prior.get("configuration_identity")!=r.get("configuration_identity"):raise PipelineError("A conflicting result already exists; restore the saved session.")
        r=prior
    else:R.store(report_dir,r)
    if phase=="test":
        from .executable_state import note_single
        note_single(folder,s,m,r)
    s["history"].append({"key":key,"outcome":outcome,"stage":m.get("stage",""),"sha256":m["patched_sha256"],"report_id":r["report_id"],"directory":s["current"]["directory"] if phase=="test" else "",**({"configuration_identity":r["configuration_identity"]} if r.get("configuration_identity") else {})})
    s["reports"].append(r["report_id"]);previous_current=s["current"];s["current"]=None
    from .failure_diagnosis import classify
    s["last_diagnosis"]=classify(r)
    if phase=="test" and m.get("stage") in ("allocation-order-720p","allocation-order-recovery-720p"):
        s["phase"]="complete" if outcome=="works" else "exhausted"
        s["message"]="Ordering experiment passed the reported test; resolution and wider compatibility remain unverified." if outcome=="works" else "Ordering experiment failed. Original and earlier tests are preserved; evidence saved."
    elif phase=="test" and m.get("stage")=="combined-pacing-720p":
        s["phase"]="complete" if outcome=="works" else "exhausted"
        s["message"]="Combined pacing test passed the reported gameplay check; actual displayed FPS and native resolution remain unverified." if outcome=="works" else "Combined pacing test did not pass. Keep the earlier working graphics test; results saved."
    elif phase=="test" and (m.get("stage")=="arena-reduction-display-720p" or str(m.get("stage","")).startswith("arena-reduction-display-720p-lean-")):
        s["phase"]="complete" if outcome=="works" else "exhausted"
        s["message"]="Combined experiment passed the reported test; further gameplay and native-resolution checks remain." if outcome=="works" else "Combined experiment did not pass. Evidence saved for developer investigation."
    elif phase=="baseline" and outcome!="works":
        s["phase"]="blocked";s["message"]="The original game did not work. Fix the original game or test setup before testing patches."
    else:s["phase"]="prepare"
    if phase=="test" and outcome=="works":
        from .qualification import queue
        queue(s,previous_current,r)
    save(folder,s);return r

@dataclass
class Candidate:
    key:str
    stage:str
    kind:str
    value:object
    title:str
    score:int=0

def known_candidates(match,s,evidence):
    g=match.game
    # Preserve the HD goal. Never offer unrelated FPS-only/CPU-only or overlay patches as HD.
    hd_index=next((i for i,o in enumerate(g["options"]) if o["id"]=="hd"),None)
    if hd_index is None:return []
    if s["hardware"].get("cable") in ("composite","s_video"):return []
    default="".join("1" if o.get("default") and o["id"]!="overlay" else "0" for o in g["options"])
    keys=[k for k in g["combos"] if k[hd_index]=="1" and all(o["id"]!="overlay" or bit=="0" for o,bit in zip(g["options"],k))]
    order=R.rank_known(g,default,evidence,s["source_sha256"],s["hardware"],hd.REVISION,True)
    keys.sort(key=lambda k:(order.index(k) if k in order else len(order)))
    return [Candidate("hd:"+k,"known","known",k,"HD patch by Mulzoffh") for k in keys]

def enhanced_fallback_eligible(native_composites,history):
    """A missing native candidate must not make smaller real scene rasters unreachable."""
    return not native_composites or any(
        h.get("stage","").startswith("research-native-composite-") and
        h.get("outcome") in ("black_screen","freeze","crash","slow","fmv","no_improvement")
        for h in history)

def generated_candidates(xbe,res,s,evidence):
    from .beginner_patch import available
    cable=s["hardware"].get("cable")
    if cable not in ("component","composite","s_video"):cable="component"
    target=(1280,720) if cable=="component" else (720,480)
    config=dict(target=target,ram=min(s["hardware"].get("ram_mb") or 64,128),cable=cable,mode="auto")
    from .game_scope import role_evidence
    if role_evidence(xbe,res)["role"]=="probable_launcher":return [],["Executable appears to launch another image and has no established graphics engine. Preserve it and inspect the linked executables."],config
    ready,blocked=available(xbe,res,**config)
    # Memory-recovery is a secondary lead; a failing optional lead must not block valid candidates.
    try:lean=lab.memory_recovery_variants(xbe,res,target=target,ram_mb=config["ram"],cable=cable)
    except (ValueError,AttributeError,KeyError,TypeError):lean=[]
    candidates=[c for c,_ in ready]+lean
    from .research_patch import discover
    hypotheses=discover(xbe,res,target,ram_mb=config['ram'])
    from .ltcg_display import exact_experiment,isolation_experiments
    coordinated=exact_experiment(xbe,target)
    if coordinated is not None:
        hypotheses.insert(0,(125,coordinated))
        if any(h.get("outcome") in STARTUP_FAILURES and
               h.get("stage","").endswith(coordinated.key) for h in s.get("history",[])):
            hypotheses.extend((145-i,e) for i,e in enumerate(isolation_experiments(xbe,target)))
    from .native_mode_candidate import candidate as native_candidate
    from .patch import PatchError
    try:native=native_candidate(xbe,res,target=target,ram_mb=config["ram"])
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError):native=None
    if native is not None:
        hypotheses.insert(0,(130,native))
        try:projected=native_candidate(xbe,res,target=target,ram_mb=config["ram"],projection=True)
        except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError):projected=None
        if projected is not None:hypotheses.insert(0,(135,projected))
        # Only offer nonunit original-API factors after this exact native
        # group ran slowly, and only with explicit scaling opt-in. Not adaptive.
        if s.get("allow_scaled_output") is True and any(h.get("key")=="plan:"+R.plan_hash(native.recipes) and h.get("outcome")=="slow" for h in s["history"]):
            from .scale_contract import FACTORS
            for factor in FACTORS:
                try:variant=native_candidate(xbe,res,target=target,ram_mb=config["ram"],scale_factor=factor)
                except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError):continue
                if variant is not None:hypotheses.append((30+int(factor*10),variant))
    from .sd_composite_experiment import native_variants,enhanced_variants
    try:native_composites=native_variants(xbe,res,target=target,cable=cable,ram_mb=config["ram"])
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError):native_composites=[]
    hypotheses[:0]=[(140,c) for c in native_composites]
    # If the full-size compositor is not structurally eligible, independently
    # check smaller genuine scene rasters. Their own exact preflight remains
    # mandatory, and quality tiers keep every native candidate ahead of them.
    if enhanced_fallback_eligible(native_composites,s["history"]):
        try:hypotheses.extend((80-i,c) for i,c in enumerate(enhanced_variants(xbe,res,target=target,cable=cable,ram_mb=config["ram"])))
        except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError):pass
    from .runtime_refinement import render_trials
    try:
        runtime_targets=render_trials(xbe,res,s,target=target,ram=config["ram"],cable=cable)
        hypotheses[:0]=[(145,c) for c in runtime_targets]
        from .native_continuation import emulated_observations
        if not runtime_targets and any(v.get("kind")=="surface_graph_observation" for v in emulated_observations(s)):
            blocked.append("Runtime surface graph collected; no complete original-relative creation, binding, viewport and display edit group passed preflight.")
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:
        blocked.append("Runtime target reconstruction: "+str(exc)[:200])
    from .strategy_knowledge import Index,rank_hint
    index=Index(xbe,res)
    scores={R.plan_hash(c.recipes):score+rank_hint(index.signature(c),evidence,s["source_sha256"],s["hardware"]) for score,c in hypotheses}
    candidates.extend(c for _,c in hypotheses)
    # SD-origin compositors are a separate output-only strategy, not a
    # dependency on an existing HD rendering path. Native HD remains first.
    from .sd_composite_experiment import variants as sd_composite_variants
    from .patch import PatchError
    try:sd=sd_composite_variants(xbe,res,target=target,cable=cable)
    except (PatchError,ValueError,TypeError,KeyError,AttributeError,RuntimeError):sd=[]
    # Explicit opt-in only; the advanced SD compositor remains available.
    for c in sd if s.get("allow_scaled_output") is True else ():
        candidates.append(c)
        scores[R.plan_hash(c.recipes)]=35
    # Recreate reductions of prior failed plans; bounded depth/number, exact byte dedup.
    tried={h["key"]:h for h in s["history"] if h["key"]!="baseline"}
    # Deduplicate on each pass and preserve all bounded discovery leads.
    # Previously a repeated reduction could consume the 128-entry slice.
    seen={R.plan_hash(c.recipes) for c in candidates}
    reduced_count=0
    recency={h["key"]:i for i,h in enumerate(s["history"])}
    for _ in range(3):
        more=[]
        for c in sorted(candidates,key=lambda v:recency.get("plan:"+R.plan_hash(v.recipes),-1),reverse=True):
            key="plan:"+R.plan_hash(c.recipes)
            if key not in tried or tried[key]["outcome"]=="works":continue
            for v in R.reduced_variants(c,xbe,res):
                k=R.plan_hash(v.recipes)
                if k in seen:continue
                seen.add(k);more.append(v);reduced_count+=1
                if reduced_count>=48:break
            if reduced_count>=48:break
        if not more:break
        candidates.extend(more)
        if reduced_count>=48:break
    # Develop targeted reductions of exact failed plans, not generic heap edits.
    # Reports may prioritize a reduction but never authorize new write locations.
    from .memory_recovery import variants as recovery_variants,observed_failure,FAILURES
    from .failure_diagnosis import matched_retest
    # Only local session reports can prioritize observed allocation failure.
    # Community reports remain separate compatibility-ranking evidence.
    by_report={r.get("report_id"):r for r in evidence if not r.get("issue")}
    memory={}
    # On constrained hardware proactively reduce positively identified
    # native presentation allocations. No speculative heap capacity edits.
    from .memory_preparation import prefer_lean
    if prefer_lean(s):
        for c in [v for v in candidates if v.key.startswith(("research-native-mode-","research-ltcg-display-"))][:8]:
            for strength,recovery in recovery_variants(xbe,res,c):
                k=R.plan_hash(recovery.recipes)
                savings=(recovery.estimated_color_savings_bytes or 0)+(recovery.estimated_depth_savings_bytes or 0)
                if not savings or k in memory or len(memory)>=12:continue
                # Prefer independent settings before combined reductions;
                # choose larger savings only among equally scoped trials.
                scores[k]=150-strength*10+min(9,savings//(1024*1024))
                memory[k]=recovery
    # Traverse the actual failed attempts newest first, not discovery order.
    # Retain the best score for duplicate variants, without spending extra slots.
    parents={}
    for c in candidates:parents.setdefault("plan:"+R.plan_hash(c.recipes),c)
    for prior in reversed(s["history"]):
        c=parents.get(prior["key"])
        if c is None or prior["outcome"] not in FAILURES:continue
        parent_report=by_report.get(prior.get("report_id"))
        measured=observed_failure(parent_report,prior,s["source_sha256"],s["hardware"])
        links=s.get("diagnostic_links",{})
        link=links.get(prior.get("sha256"),{}) if isinstance(links,dict) else {}
        retest=matched_retest(by_report.get(link.get("report_id")) if isinstance(link,dict) else None,prior,parent_report,s)
        hint=bool(retest and retest["memory_priority"])
        for strength,recovery in recovery_variants(xbe,res,c):
            k=R.plan_hash(recovery.recipes)
            savings=(recovery.estimated_color_savings_bytes or 0)+(recovery.estimated_depth_savings_bytes or 0)
            bonus=min(9,savings//(4*1024*1024))
            score=110+strength*5+(20 if measured else 10 if hint else 0)+bonus
            if k in memory and score<=scores[k]:continue
            if k not in memory and len(memory)>=24:continue
            scores[k]=score;memory[k]=recovery
    candidates.extend(memory.values())
    # At most three siblings from one most recent positively scoped failed
    # parent. Keep simple presentation alternatives ahead of composite work.
    from .internal_composite_experiment import scoped_recovery
    from .patch import PatchError
    for prior in reversed(s["history"]):
        c=parents.get(prior["key"])
        if c is None or prior["outcome"] not in FAILURES:continue
        parent_report=by_report.get(prior.get("report_id"))
        links=s.get("diagnostic_links",{})
        link=links.get(prior.get("sha256"),{}) if isinstance(links,dict) else {}
        retest=by_report.get(link.get("report_id")) if isinstance(link,dict) else None
        try:inner=scoped_recovery(xbe,res,c,prior,s,parent_report,retest)
        except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError):inner=[]
        if not inner:continue
        for recovery in inner[:3]:
            k=R.plan_hash(recovery.recipes)
            if k in scores or k in memory:continue
            saving=(recovery.estimated_color_savings_bytes or 0)+(recovery.estimated_depth_savings_bytes or 0)
            # Smallest nominal reduction wins among composite siblings.
            scores[k]=104-min(9,saving//(512*1024))
            candidates.append(recovery)
        break
    from .runtime_refinement import compose_working_arena
    try:
        for c in compose_working_arena(xbe,res,s,candidates):
            candidates.append(c);scores[R.plan_hash(c.recipes)]=155
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError):pass
    from .pushbuffer_recovery import compose as compose_pushbuffer
    try:
        for c in compose_pushbuffer(xbe,res,s,candidates):
            candidates.append(c);scores[R.plan_hash(c.recipes)]=156
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError):pass
    from .tagged_pool_recovery import compose as compose_pool
    try:
        for c in compose_pool(xbe,res,s,candidates):
            candidates.append(c);scores[R.plan_hash(c.recipes)]=170
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:
        blocked.append("Tagged root pool composition: "+str(exc)[:180])
    from .fmv_retention import compose as compose_fmv
    try:
        for c in compose_fmv(xbe,res,s,candidates):
            candidates.append(c);scores[R.plan_hash(c.recipes)]=157
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:
        blocked.append("Native movie format composition: "+str(exc)[:180])
    unique={}
    for c in candidates:
        if not c.ready or lab.preflight(xbe,res,c)[0]:continue
        k="plan:"+R.plan_hash(c.recipes)
        if k not in unique or (c.key.startswith(("research-native-mode-","research-native-composite-")) and not unique[k].stage.startswith(("research-native-mode-","research-native-composite-"))) or (c.key.startswith("research-memory-recovery-") and not unique[k].stage.startswith("research-memory-recovery-")):
            ok,bad=R.evidence_score(evidence,s["source_sha256"],s["hardware"],plan=k[5:])
            unique[k]=Candidate(k,c.key,"generated",c,c.title,scores.get(k[5:],0)+max(-10,min(10,ok-bad)))
    return list(unique.values()),blocked,config

STARTUP_FAILURES=frozenset(("black_screen","freeze","crash"))

def recipe_edits(candidate):
    """Compare exact original-relative edits, not labels or patch addresses alone."""
    if candidate.kind!="generated":return frozenset()
    return frozenset((r.va,r.expected,r.new) for r in candidate.value.recipes)

def isolation_rank(candidate,parent,failed):
    """Rank strict subsets of the latest failed plan; no causal inference.

    Prefer a subset that does not contain an already failed smaller plan,
    then a balanced split of atomic recipe groups. These are ordering hints
    only: non-monotonic interactions can make any subset succeed or fail.
    """
    if not parent or candidate.kind!="generated":return None
    edits=recipe_edits(candidate)
    if not edits or not edits<recipe_edits(parent):return None
    units={}
    for r in parent.value.recipes:
        units.setdefault(r.group or r.id,set()).add((r.va,r.expected,r.new))
    # A candidate from independent discovery must not bisect a parent group.
    if any(edits&unit and not unit<=edits for unit in units.values()):return None
    kept={r.id for r in parent.value.recipes if (r.va,r.expected,r.new) in edits}
    if any(not set(r.depends_on)<=kept for r in parent.value.recipes if r.id in kept):return None
    count=sum(unit<=edits for unit in units.values())
    if not 0<count<len(units):return None
    contained=sum(bool(v) and v<=edits for v in failed)
    return (-contained,-abs(len(units)-2*count))

def select_next(candidates,s,diagnosis=None):
    history=[h for h in s["history"] if h["key"]!="baseline"]
    tried={h["key"] for h in history}
    if len(history)>=MAX_TESTS:
        if history[-1]["outcome"]=="works":return None,"complete","The latest test passed. The test budget is complete; keep the last working output."
        return None,"exhausted","Test limit reached. Results are saved for developer investigation."
    if history and history[-1]["outcome"]=="works" and history[-1]["stage"].startswith("mulzoffh-"):
        return None,"complete","The credited HD patch passed your test. Keep the tested copy; further gameplay checks are recommended."
    from .quality_selection import allowed
    from .prehd_optimization import hd_preferences
    preferred,rejected=hd_preferences(s)
    from .research_patch import weak_automatic_candidate
    from . import refinement_policy as RP
    pending=[c for c in candidates if c.key not in tried and c.key not in rejected and allowed(c,s) and not weak_automatic_candidate(c) and not RP.rejection(c,s)]
    retained=RP.retained_parent(candidates,s)
    last=history[-1] if history else None
    if last and last["outcome"] in ("works","no_improvement") and last["stage"] in ("projection","surfaces","display"):
        stages=["display","surfaces","projection"]
        pending=[c for c in pending if c.kind=="generated" and c.stage in stages and stages.index(c.stage)>stages.index(last["stage"])]
        if not pending:
            if last["outcome"]=="works":return None,"complete","The last test passed. No further linked improvement is available; native resolution is not independently verified."
            pending=[c for c in candidates if c.key not in tried and c.key not in rejected and c.stage.startswith("research-") and allowed(c,s) and not weak_automatic_candidate(c) and not RP.rejection(c,s)]
    elif last and last["outcome"]=="works":
        return None,"complete","The diagnostic variant passed your test. Keep it for further gameplay checks; it may not be a complete HD patch."
    if not pending:return None,"exhausted" if history else "blocked","No further structurally valid experiment could be generated. Your reports include the recognition results for developer investigation."
    # Coordinated mutations are escalation, not first-line black-screen recovery.
    # Only unlock a combined plan after an exact component ran but did not improve video.
    if any(c.stage.startswith("research-coordinated-") for c in pending):
        usable=[h for h in history if h["outcome"]=="no_improvement"]
        tested={h["key"] for h in usable}
        components=[c for c in candidates if c.kind=="generated" and c.key in tested and not c.stage.startswith("research-coordinated-")]
        def supported(c):
            combined={(r.va,r.expected,r.new) for r in c.value.recipes}
            return any({(r.va,r.expected,r.new) for r in x.value.recipes}<combined for x in components)
        pending=[c for c in pending if not c.stage.startswith("research-coordinated-") or supported(c)]
    by_key={c.key:c for c in candidates}
    parent=by_key.get(last["key"]) if last and last["outcome"] in STARTUP_FAILURES else None
    failed=[recipe_edits(by_key[h["key"]]) for h in history[:-1] if h["outcome"] in STARTUP_FAILURES and h["key"] in by_key]
    from .failure_diagnosis import ISOLATION_HINTS
    isolate_first=bool(parent and diagnosis and diagnosis.get("code") in ISOLATION_HINTS and not diagnosis.get("memory_priority"))
    def priority(c):
        from .memory_preparation import prefer_lean
        if not last and c.key in preferred:return (6,c.score,0)
        if c.stage.startswith(("research-prehd-pool-","research-prehd-pushbuffer-","research-runtime-heap-")):return (5,c.score,0)
        if not last and c.stage=="research-runtime-targets":return (3,c.score,0)
        if not last and prefer_lean(s) and c.stage.startswith("research-memory-recovery-") and c.score>=120:
            return (5,c.score,0)
        if c.stage.startswith("research-sd-composite-"):return (0,-10000,c.score)
        if c.stage.startswith(("research-native-mode-","research-native-composite-")) and (not last or last["outcome"]=="no_improvement"):return (1 if not last else 4,0,c.score)
        if c.stage.startswith("research-ltcg-display-"):
            return (4 if not last or last["outcome"]=="no_improvement" else 3,c.score,0)
        if c.stage.startswith("research-coordinated-"):
            return (4,c.score,0) if last and last["outcome"]=="no_improvement" else (-2,c.score,0)
        if last and last["outcome"]!="works" and not (last["outcome"]=="no_improvement" and last["stage"] in ("display","surfaces","projection")):
            # Prefer smaller or memory-reduced changes after startup failure.
            if c.kind=="known":return (0,-sum(a!=b for a,b in zip(c.value,last["key"].removeprefix("hd:"))),-c.value.count("1"))
            if c.stage.startswith("research-memory-recovery-"):
                # Prefer recovery of the latest failed parent, not an older
                # unrelated hypothesis. Graphics/constraint hints favor
                # exact isolation first but never ban a memory experiment.
                related=not parent or recipe_edits(parent)<recipe_edits(c)
                return (3 if isolate_first or not related else 5,c.score,0)
            isolation=isolation_rank(c,parent,failed)
            if isolation is not None:return (4,*isolation,c.score)
            if c.stage.startswith("display-lean"):return (3,c.score,0)
            if "-reduce-" in c.stage:return (2,c.score,-len(c.value.recipes))
            if c.stage=="display":return (1,c.score,0)
            if c.stage.startswith("research-"):return (2 if c.stage.startswith("research-lean-") else 1,c.score,0)
            # Do not escalate to a larger untested cumulative patch after a failed baseline display.
            return (-1,c.score,0)
        if c.kind=="known":return (2,0,0)
        return (0,{"display":3,"surfaces":2,"projection":1}.get(c.stage,0),c.score)
    if last and last["outcome"]!="works" and not (last["outcome"]=="no_improvement" and last["stage"] in ("display","surfaces","projection")):
        pending=[c for c in pending if c.kind=="known" or priority(c)[0]>=0]
        if not pending:return None,"exhausted","The tested patch failed and no further isolated or memory-reduced experiment is available."
    if not pending:return None,"exhausted" if history else "blocked","No additional eligible isolated experiment is available."
    from .quality_selection import fallback_tier
    # A useful prior edit is a preference, not a hard dependency. Keep the
    # diagnostic/quality tier ahead of retention so rollback remains possible.
    from .research_scheduler import signals,hd_hint
    research_signals=signals(s) if not last else frozenset()
    def ranked(c):
        rank=priority(c)
        return (-fallback_tier(c),RP.pool_backoff(c,parent,diagnosis),rank[0],RP.retention(c,retained),rank[1:],hd_hint(c,research_signals))
    return max(pending,key=ranked),"test",""

def set_scaled_fallback(folder,s,enabled):
    """Explicit per-session opt-in; never change an awaiting test."""
    if type(enabled)!=bool or s.get("phase") not in ("baseline","blocked","exhausted"):
        raise PipelineError("Change fallback preference before testing or after investigation ends.")
    if enabled and s.get("phase") in ("blocked","exhausted"):
        if (s.get("multi_summary") or not confirmed_baseline(s) or not s.get("history")
            or s["history"][0].get("key")!="baseline" or s["history"][0].get("outcome")!="works"
            or len(s["history"])-1>=MAX_TESTS or any(h.get("outcome")=="works" for h in s["history"][1:])):
            raise PipelineError("No eligible single-XBE fallback continuation remains.")
        s["phase"]="prepare";s["current"]=None;s["message"]=""
    s["allow_scaled_output"]=enabled
    save(folder,s)

def can_resume_development(s):
    return s.get("phase") in ("blocked","exhausted") and s.get("hardware_confirmed") and bool(s.get("history")) and s["history"][0].get("key")=="baseline" and s["history"][0].get("outcome")=="works" and len(s["history"])-1<MAX_TESTS and s.get("development_revision",0)<DEVELOPMENT_REVISION

def resume_development(folder,s):
    if not can_resume_development(s):raise PipelineError("No new development methods are available for this session.")
    from .native_continuation import refresh_legacy_suite,refresh_partial_suite
    if not refresh_partial_suite(s):refresh_legacy_suite(s)
    s["phase"]="prepare";s["message"]="";s["current"]=None;save(folder,s)

def advance(folder,s,report_dir,kb_path,packer="",converter="",progress=lambda text:None,stopped=lambda:False,analysis=None,sync_reports=False,diagnostic_helper=None):
    """Generate only the next eligible output. Reopen original source on every attempt."""
    if not s.get("hardware_confirmed") or not profile_ready(s.get("hardware")):raise PipelineError("Confirm target Xbox details before generating patches.")
    if s["phase"]!="prepare":raise PipelineError("Report the current test before generating another.")
    folder=Path(folder)
    from .native_continuation import pending
    if pending(folder,s):return s,analysis
    with source_game(s["source"],packer,converter) as (xbe,media):
        checked_source(s,xbe)
        progress("Checking all game executables and possible launch relationships…")
        from .game_scope import scope,summary
        inventory=scope(xbe,media)
        if stopped():return s,analysis
        # Keep the full inventory separate from session/public reports.
        # The bounded session stores only a summary and gate state.
        atomic(folder/"executable-scope.json",inventory)
        s["executable_scope"]={"source_kind":inventory["source_kind"],"member_count":len(inventory["members"]),"missing_count":len(inventory["missing_targets"]),"multi_executable":inventory["multi_executable"],"warning":inventory["warning"]}
        if media is not None and inventory["multi_executable"]:
            from .multi_game import prepare
            return prepare(folder,s,media,inventory,report_dir,kb_path,packer,progress,stopped)
        from .qualification import queue_baseline
        if queue_baseline(folder,s,xbe,media,inventory,stopped=stopped):
            return s,analysis
        from . import executable_state as E
        E.inventory(folder,s,inventory["members"])
        target_record=E.open_target(folder,s,inventory["members"][0],xbe.sha256())
        ini_name=C.choose_name(media)
        from .runtime_io import inspect as runtime_inspect
        try:target_record["runtime_preflight"]=runtime_inspect(xbe,inventory["members"][0]["path"],ini_name)
        except C.ConfigError as exc:target_record["runtime_preflight"]={"injected":False,"reason":str(exc)}
        from .cpu_compat import inspect as cpu_inspect
        target_record["cpu_compatibility"]=cpu_inspect(xbe,s["hardware"])
        E.save(folder,target_record)
        if not target_record["analysis"]:
            target_record["analysis"]=E.describe(xbe,None);E.save(folder,target_record)
        from . import memory_preparation as M
        if M.revisit(s) and s.get("memory_revisit_revision")!=M.MEMORY_SCAN_REVISION:
            s["memory_revisit_revision"]=M.MEMORY_SCAN_REVISION
            from .native_continuation import refresh_partial_suite
            refresh_partial_suite(s)
            save(folder,s)
        if M.awaiting(s):return s,analysis
        if M.due(s):
            from .native_continuation import refresh_partial_suite
            if refresh_partial_suite(s):save(folder,s)
            progress("Checking heaps, arena capacities and allocation lifetimes before 720p…")
            if analysis is None or getattr(getattr(analysis,"xbe",None),"sha256",lambda:None)()!=xbe.sha256():
                from .analysis import Analyzer
                from .kb import KnowledgeBase
                kb=KnowledgeBase(kb_path)
                try:analysis=Analyzer(xbe,kb,False,lambda stage,fraction:progress("Memory analysis: "+stage+" "+str(int(fraction*100))+"%"),cancel=stopped).run()
                finally:kb.close()
            if stopped():return s,analysis
            from .native_continuation import prepare_if_needed
            if prepare_if_needed(folder,s,xbe,analysis,helper=diagnostic_helper,progress=progress,stopped=stopped):return s,analysis
            if s.get("diagnostic_route")=="hardware" and not s.get("hardware_diagnostic_reviewed"):
                s.pop("hardware_probe_requested",None);save(folder,s);return s,analysis
            if stopped():return s,analysis
            memory=M.scan(xbe,analysis,s,media=media,stopped=stopped)
            if stopped():return s,analysis
            s["memory_preparation"]=memory
            atomic(folder/"memory-preparation.json",memory)
            from .session_log import append
            append(folder,"memory_preparation",result=memory)
            save(folder,s)
            if M.awaiting(s):return s,analysis
        from . import prehd_optimization as O
        if M.first_hd(s) and s.get("memory_preparation") and not s["memory_preparation"].get("heap_recovery_verified"):
            if analysis is None or getattr(getattr(analysis,"xbe",None),"sha256",lambda:None)()!=xbe.sha256():
                from .analysis import Analyzer
                analysis=Analyzer(xbe,learn=False,cancel=stopped).run()
            if stopped():return s,analysis
            if O.prepare(folder,s,xbe,analysis,media,inventory,packer,progress,stopped,diagnostic_helper=diagnostic_helper):return s,analysis
            if stopped():return s,analysis
        memory=s.get("memory_preparation") or {}
        if memory and not memory.get("heap_recovery_verified"):
            progress("Memory recovery unverified; selecting only supported isolated HD hypotheses, not assuming available RAM.")
        progress("Developing a resolution patch for this game…")
        if sync_reports and not stopped():refresh_evidence(report_dir,progress)
        evidence=R.combined_reports(R.read_reports(report_dir),R.load_shared_cache(report_dir))
        match=hd.identify(bytes(xbe.data),hd.load_catalog())
        config=None;blocked=[]
        candidates=known_candidates(match,s,evidence) if match else []
        known_next,known_phase,_=select_next(candidates,s)
        in_generated=any(h["key"].startswith("plan:") for h in s["history"])
        preferred,_=O.hd_preferences(s)
        from .runtime_refinement import has_working_arena
        memory_worked=any(t.get("outcome")=="works" for t in (s.get("memory_preparation") or {}).get("optimization_trials",[]))
        if preferred or memory_worked or has_working_arena(s) or not match or in_generated or (known_next is None and known_phase!="complete" and len(s["history"])-1<MAX_TESTS):
            if analysis is None or getattr(getattr(analysis,"xbe",None),"sha256",lambda:None)()!=xbe.sha256():
                from .analysis import Analyzer
                from .kb import KnowledgeBase
                kb=KnowledgeBase(kb_path)
                try:analysis=Analyzer(xbe,kb,False,lambda stage,fraction:progress("Analysing game… "+str(int(fraction*100))+"%"),cancel=stopped).run()
                finally:kb.close()
            target_record["analysis"]=E.describe(xbe,analysis);target_record["analysis"]["development_revision"]=DEVELOPMENT_REVISION
            E.save(folder,target_record)
            candidates,blocked,config=generated_candidates(xbe,analysis,s,evidence)
            if match:progress("Trying independent analysis after known patch options…")
        if stopped():return s,analysis
        if s.get("memory_preparation"):
            atomic(folder/"memory-preparation.json",s["memory_preparation"])
        target_record["planning"]=[{"key":c.key,"stage":c.stage,"kind":c.kind,"title":c.title,"score":c.score} for c in candidates[:512]]
        E.save(folder,target_record)
        # A prior working result is a preference in select_next, not a
        # mandatory subset: a later transition may require reverting one edit.
        from .failure_diagnosis import session_diagnosis
        diagnosis=session_diagnosis(s,evidence)
        from .offline_retest import selection_hint
        offline_hint=selection_hint(folder,s) if diagnosis is not None else None
        if offline_hint and (not diagnosis.get("memory_priority") or offline_hint["code"]=="offline_pool_pressure"):
            diagnosis=offline_hint
        candidate,phase,message=select_next(candidates,s,diagnosis)
        from .session_log import append,plan,manifest_summary
        from .research_patch import weak_automatic_candidate
        for rejected in candidates:
            if weak_automatic_candidate(rejected):
                reason="Unlinked dimension arguments or zero supporting presentation fields; retain as research lead, not automatic HD test."
                blocked.append(rejected.title+": "+reason)
                append(folder,"candidate_rejected",candidate=plan(rejected),reason=reason)
        from .refinement_policy import audit
        refinement=audit(candidates,s,candidate)
        atomic(folder/"refinement-selection.json",refinement)
        append(folder,"candidate_selection",diagnosis=diagnosis,available_count=len(candidates),selected=plan(candidate) if candidate else None,phase=phase,reason=message,refinement=refinement)
        # Do not ask users to test a byte-identical output twice. Failed writer
        # validation is a candidate rejection, not a gameplay observation.
        from .patch import PatchError
        import shutil
        while candidate is not None:
            if stopped():return s,analysis
            progress("Creating your next test…")
            append(folder,"candidate_attempt",candidate=plan(candidate))
            directory=Path(tempfile.mkdtemp(prefix="test-",dir=folder));out=directory/"default.xbe"
            try:
                if candidate.kind=="known":meta=hd.export(match,candidate.value,out)
                else:
                    lab.save_experiment(xbe,analysis,candidate.value,out,ram_mb=config["ram"],active_mode="auto",cable=config["cable"])
                    meta=json.loads(Path(str(out)+".xbetune-lab.json").read_text(encoding="utf-8"))
                if meta["patched_sha256"] in ({s["source_sha256"]}|{h["sha256"] for h in s["history"]}):raise PatchError("Output duplicates an earlier test or the original")
                E.note_candidate(folder,target_record,meta,candidate.key)
                # Verified binary-only patch is optional: an invalid section
                # digest or unsupported reference format must not block testing.
                from .jmp_export import export as export_jmp
                try:
                    patch_path=directory/"default.JMP"
                    jmp_info=export_jmp(xbe, Xbe(out.read_bytes()), patch_path,
                        recipes=getattr(candidate.value,"recipes",()),author=meta.get("author","XBETune"))
                    atomic(directory/"jmp-export.json",jmp_info)
                except (OSError,ValueError,PatchError,XbeError) as exc:
                    append(folder,"jmp_export_unavailable",reason=str(exc)[:240])
                config_path=inventory["members"][0]["path"]
                configuration=C.write(directory,[C.single_row(config_path,meta)],media,name=ini_name,hardware=s["hardware"])
                debug_coverage=E.note_debug_coverage(folder,target_record,meta,ini_name)
                atomic(directory/"debug-coverage.json",debug_coverage)
                append(folder,"candidate_exported",candidate=plan(candidate),directory=directory.name,manifest=manifest_summary(meta),ini_sha256=configuration.get("sha256"))
                break
            except (hd.CatalogError,PatchError,C.ConfigError) as exc:
                # Source identity failures must stop, not silently skip candidates.
                if xbe.path and digest(xbe.path)!=s["source_sha256"]:raise PipelineError("The original executable changed.") from exc
                append(folder,"candidate_rejected",candidate=plan(candidate),reason=str(exc))
                shutil.rmtree(directory)
                blocked.append(candidate.title+": "+str(exc));candidates=[c for c in candidates if c.key!=candidate.key]
                candidate,phase,message=select_next(candidates,s,diagnosis)
        if candidate is None:
            s["development_revision"]=DEVELOPMENT_REVISION
            s["phase"]=phase;s["message"]=message;s["details"]=blocked[:30]
            if phase in ("blocked","exhausted") and (not any(h["key"]!="baseline" for h in s["history"]) or not candidates):
                r=R.manifest_report({"source_sha256":s["source_sha256"],"patched_sha256":s["source_sha256"],"stage":"recognition","patch_ids":[]},
                     {"outcome":"no_patch","environment":s["hardware"].get("environment"),"baseline":"yes" if baseline_observed(s) else "unknown"},s["hardware"],{"title_id":s["title_id"]})
                if analysis is not None:
                    from collections import Counter
                    r["recognition_summary"]=dict(Counter(R.token(f.category,64) for f in analysis.findings if R.token(f.category,64)).most_common(24))
                    from .allocation_inventory import summary as allocation_summary
                    r["allocation_inventory"]=allocation_summary(xbe,analysis)
                    from .allocation_order import summary as order_summary
                    r["allocation_order"]=order_summary(xbe,analysis)
                    from .allocation_dependencies import summary as dependency_summary
                    r["allocation_dependencies"]=dependency_summary(xbe,analysis)
                    from .allocation_consumers import summary as consumer_summary
                    r["allocation_consumers"]=consumer_summary(xbe,analysis)
                    from .allocation_lifetime import summary as lifetime_summary
                    r["allocation_lifetime"]=lifetime_summary(xbe,analysis)
                    from .heap_inventory import summary as heap_summary
                    r["heap_inventory"]=heap_summary(xbe,analysis)
                    from .arena_capacity import summary as arena_summary
                    r["arena_capacity"]=arena_summary(xbe,analysis)
                    from .render_dependencies import inventory as rendering_dependencies
                    r["render_dependencies"]=rendering_dependencies(analysis)
                    from .nv2a_dependencies import summary as gpu_summary
                    r["nv2a_dependencies"]=gpu_summary(analysis)
                    from .allocation_layout import gpu_links
                    r["gpu_allocation_links"]=gpu_links(xbe,analysis)
                    from .frame_analysis import summary as timing_summary
                    timing=timing_summary(analysis)
                    if timing is not None:r["timing_inventory"]=timing
                r["report_id"]=R.sha256((s["id"]+":no-patch").encode()).hexdigest()[:32]
                if not (Path(report_dir)/(r["report_id"]+".json")).exists():R.store(report_dir,r)
                if r["report_id"] not in s["reports"]:s["reports"].append(r["report_id"])
            save(folder,s);return s,analysis
        # Persist XBE before optional pack. Never lose a valid output due to missing tooling.
        s["current"]={"directory":directory.name,"key":candidate.key,"sha256":meta["patched_sha256"],"title":candidate.title,"author":meta.get("author","XBETune"),"disc":"","media_pending":bool(media),"media_note":"Use this XBE with a separate copy of the complete original game. It is not a standalone game."}
        from .fmv_retention import is_combined
        if is_combined(meta.get("stage")):
            s["current"]["fmv_playback_required"]=True
            s["current"]["media_note"]+=" Combined native 720p and movie-format experiment: complete the same cinematic, check colours/audio and gameplay, then mark both Gameplay and Cinematic playback. Untested movie playback remains unqualified."
        s["current"].update(configuration=configuration,configuration_path=config_path,debug_coverage="debug-coverage.json")
        s["development_revision"]=DEVELOPMENT_REVISION;s["phase"]="test";save(folder,s)
        if media or (s.get("incremental_output") is True and s["hardware"].get("environment")=="original_xbox"):
            prepare_media(folder,s,media,out,meta,packer,progress,stopped)
        return s,analysis


def prepare_game_copy(media,patched,dest,meta,progress=lambda s:None,stopped=lambda:False,*,baseline_confirmed=False,configuration=None):
    """Prepare an isolated full folder, not a disc containing only an XBE."""
    import shutil
    from .game_coverage import _safe_tree
    from .media_dependencies import require,require_copy
    media=Path(media).resolve();dest=Path(dest).resolve()
    if media==dest or media in dest.parents:raise PipelineError("Output must be outside the game folder.")
    if dest.exists():raise PipelineError("Game output already exists.")
    paths=_safe_tree(media)
    entry=[p for p in paths if p.parent==media and p.name.lower()=="default.xbe"]
    if len(entry)!=1 or digest(entry[0])!=meta["source_sha256"]:raise PipelineError("Original game revision does not match the test.")
    size=sum(p.stat().st_size for p in paths)+Path(patched).stat().st_size
    if shutil.disk_usage(dest.parent).free<size+64*1024*1024:raise PipelineError("Not enough space for a complete game copy.")
    temp=Path(tempfile.mkdtemp(prefix=".game-",dir=dest.parent))
    try:
        # Preserve empty original directories as well as files.
        for base,dirs,_ in os.walk(media,followlinks=False):
            for name in dirs:
                d=Path(base)/name
                if d.is_symlink():raise PipelineError("Game directory changed during copying.")
                (temp/d.relative_to(media)).mkdir(parents=True,exist_ok=True)
        for p in paths:
            if stopped():raise PipelineError("Game preparation stopped.")
            if p==entry[0] or p.name.lower().endswith((".xbetune-lab.json",".xbetune-patch.json",".xbetune-xiso.json")):continue
            if p.is_symlink() or not p.is_file():raise PipelineError("Game files changed during copying.")
            output=temp/p.relative_to(media);output.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,output)
        shutil.copy2(patched,temp/"default.xbe")
        if digest(temp/"default.xbe")!=meta["patched_sha256"]:raise PipelineError("Copied test executable failed verification.")
        if digest(entry[0])!=meta["source_sha256"]:raise PipelineError("Original executable changed during copying.")
        progress("Checking complete game dependencies…")
        report=require_copy(temp,media) if baseline_confirmed else require(temp)
        if configuration:C.copy(Path(patched).parent,temp,configuration)
        temp.rename(dest)
        return report
    finally:
        if temp.exists():shutil.rmtree(temp)


def validate_test_media(folder,s):
    c=s["current"];directory=Path(folder)/c["directory"]
    if str(c.get("key","")).startswith("multi:"):
        from .multi_game import verify
        verify(folder,s);return
    if c.get("incremental"):
        from .incremental_output import verify_single
        _,m=current_manifest(folder,s);verify_single(directory,c,m)
    if c.get("game_folder")=="game":
        if c.get("configuration"):C.verify(directory/"game",c["configuration"])
        if digest(directory/"game"/"default.xbe")!=c["sha256"]:raise PipelineError("The prepared game executable changed. Restore the test output.")
    if c.get("disc")=="test.iso":
        st=(directory/"test.iso").stat()
        stamp=c.get("disc_stamp")
        if stamp and stamp!=[st.st_size,st.st_mtime_ns]:raise PipelineError("The prepared disc changed. Restore the test output.")
    if c.get("media_pending"):raise PipelineError("Complete game preparation is unfinished. Retry before reporting.")

def dependency_note(count):
    return (" "+str(count)+" unresolved static path references were already absent in the original; testing can continue. This does not prove every game stage works.") if count else ""

def baseline_observed(s):
    """An actual user-recorded original-game test, not a workflow assumption."""
    return confirmed_baseline(s) and any(h.get("key")=="baseline" and h.get("sha256")==s.get("source_sha256") and h.get("outcome")=="works" and h.get("evidence")!="assumed_working" and bool(h.get("report_id")) for h in s.get("history",[]))

def confirmed_baseline(s):
    """Original accepted for development; this alone does not prove it boots."""
    source=s.get("source_sha256")
    return R.hashval(source) and s.get("hardware_confirmed") is True and any(
        h.get("key")=="baseline" and h.get("outcome")=="works" and h.get("sha256")==source
        for h in s.get("history",[]))

def prepare_media(folder,s,media,out,meta,packer,progress,stopped):
    """A folder is preferred for hardware, an independently checked disc for xemu."""
    c=s["current"];directory=Path(out).parent
    c["media_pending"]=True;save(folder,s)
    errors=[]
    baseline_confirmed=confirmed_baseline(s)
    if s.get("incremental_output") is True and s["hardware"].get("environment")=="original_xbox":
        try:
            if stopped():raise PipelineError("Preparation cancelled")
            progress("Preparing changed XBE and INI only…")
            dep={}
            if media is not None:
                from .media_dependencies import require_virtual
                dep=require_virtual(media,{c["configuration_path"].casefold():out},baseline_confirmed=baseline_confirmed)
            from .incremental_output import single
            c["incremental"]=single(directory,c,meta);c["media_pending"]=False
            c["media_note"]="Patched XBE and static companion INI. Manual transfer provides original replacement filenames; copy into the matching game folder and launch its original entry XBE. Back up existing files before replacing if desired. PC source stays unchanged."+dependency_note(len(dep.get("preexisting_unresolved_paths",[])))
            if media is None:c["media_note"]+=" Original assets were not supplied; their availability is not verified."
            save(folder,s);return
        except Exception as exc:
            c["media_note"]="Changed-file preparation could not finish: "+str(exc);save(folder,s);return
    if packer and s["hardware"].get("environment")!="original_xbox" and not stopped():
        try:
            progress("Preparing test disc…")
            from .bridge_xemu import build_test_xiso
            disc=directory/"test.iso"
            info=build_test_xiso(media,out,disc,packer,manifest_path=str(out)+".xbetune-lab.json",progress=lambda stage,n,total:progress(stage),baseline_confirmed=baseline_confirmed,configuration=c.get("configuration"))
            if not info.get("xbe_readback_verified"):raise PipelineError("Disc contents were not independently verified.")
            st=disc.stat();c["disc"]="test.iso";c["disc_stamp"]=[st.st_size,st.st_mtime_ns]
            c["media_note"]="Complete test disc. Open it in xemu."+dependency_note(info.get("preexisting_unresolved_count",0));c["media_pending"]=False;save(folder,s);return
        except Exception as e:errors.append(str(e))
    if not stopped() and s["hardware"].get("environment")!="xemu":
        try:
            progress("Preparing complete game folder…")
            dependency=prepare_game_copy(media,out,directory/"game",meta,progress,stopped,baseline_confirmed=baseline_confirmed,configuration=c.get("configuration"))
            c["game_folder"]="game";c["media_note"]="Complete test game folder. Transfer it to your Xbox without replacing your original game."+dependency_note(len((dependency or {}).get("preexisting_unresolved_paths",[])));c["media_pending"]=False;save(folder,s);return
        except Exception as e:errors.append(str(e))
    c["media_note"]="Complete test preparation is unfinished. "+(" ".join(errors) if errors else "Required disc tools or complete game files are unavailable.")
    save(folder,s)

def retry_media(folder,s,packer="",converter="",progress=lambda s:None,stopped=lambda:False):
    if s["phase"]!="test":raise PipelineError("No current test.")
    out,meta=current_manifest(folder,s)
    if not s["current"].get("media_pending"):return s
    with source_game(s["source"],packer,converter) as (xbe,media):
        checked_source(s,xbe)
        if media is None and not (s.get("incremental_output") is True and s["hardware"].get("environment")=="original_xbox"):raise PipelineError("The complete original game is required.")
        prepare_media(folder,s,media,out,meta,packer,progress,stopped)
    return s

def session_reports(s,report_dir):
    records=[]
    for rid in s["reports"]:
        if not isinstance(rid,str) or len(rid)!=32 or any(c not in "0123456789abcdef" for c in rid):continue
        try:
            record=json.loads((Path(report_dir)/(rid+".json")).read_text(encoding="utf-8"))
            if R.valid(record) and record["source_sha256"]==s["source_sha256"]:records.append(record)
        except (OSError,ValueError,TypeError):continue
    return records


def refresh_evidence(report_dir,progress=lambda s:None):
    """Bounded public feed refresh; offline cache is sufficient."""
    import time
    cache=Path(report_dir)/"shared-cache.json"
    try:
        if time.time()-cache.stat().st_mtime<86400:return
    except OSError:pass
    try:
        progress("Checking community test results…")
        records,_=R.fetch_shared(max_pages=2)
        R.save_shared_cache(report_dir,R.combined_reports(records,R.load_shared_cache(report_dir)))
    except Exception:
        progress("Community reports unavailable; continuing locally.")
