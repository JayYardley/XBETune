"""Initial coordinated game copy: consider all present executables.
Combined results never train individual executable compatibility.
"""
import json,os,shutil,tempfile
from pathlib import Path
from . import auto_pipeline as A,hd_catalog as hd,test_lab as lab,reports as R
from .xbe import Xbe
from .patch import PatchError
from . import patch_config as C
STAGE="multi-executable-test"

def choose(x,s,out,kb_path,evidence,progress,stopped):
    from .analysis import Analyzer
    from .kb import KnowledgeBase
    from . import executable_state as E
    record=s.get("_target_record");folder=s.get("_target_folder")
    local={**s,"source_sha256":x.sha256(),"history":[],"reports":[]}
    catalog=hd.load_catalog();match=hd.identify(bytes(x.data),catalog)
    # Always analyse this exact executable independently, even if a catalog
    # match can supply a patch. No analysis is reused from another member.
    kb=KnowledgeBase(kb_path)
    try:res=Analyzer(x,kb,False,lambda stage,fraction:progress("Analysing executable… "+str(int(fraction*100))+"%"),cancel=stopped).run()
    finally:kb.close()
    if stopped():raise A.PipelineError("Cancelled")
    if record is not None:
        record["analysis"]=E.describe(x,res);record["analysis"]["development_revision"]=A.DEVELOPMENT_REVISION
        E.save(folder,record)
    from .game_scope import role_evidence
    if role_evidence(x,res)["role"]=="probable_launcher" and not match:return None
    if (match and "1" in match.key) or (not match and hd.legacy(bytes(x.data),catalog)):return None
    candidates=A.known_candidates(match,local,evidence) if match else []
    config=None
    if not candidates:
        candidates,_,config=A.generated_candidates(x,res,local,evidence)
    if record is not None:
        record["planning"]=[{"key":c.key,"stage":c.stage,"kind":c.kind,"title":c.title,"score":c.score} for c in candidates[:512]]
        E.save(folder,record)
    while candidates and not stopped():
        c,_,_=A.select_next(candidates,local)
        if c is None:break
        try:
            if c.kind=="known":meta=hd.export(match,c.value,out)
            else:
                lab.save_experiment(x,res,c.value,out,ram_mb=config["ram"],active_mode="auto",cable=config["cable"])
                meta=json.loads(Path(str(out)+".xbetune-lab.json").read_text(encoding="utf-8"))
            if meta["source_sha256"]!=x.sha256() or A.digest(out)!=meta["patched_sha256"] or meta["patched_sha256"]==x.sha256():raise PatchError("Candidate identity differs")
            if record is not None:E.note_candidate(folder,record,meta,c.key)
            return meta
        except (PatchError,hd.CatalogError):
            for p in out.parent.glob(out.name+"*"):p.unlink()
            candidates=[v for v in candidates if v.key!=c.key]
    return None

def safe(root,rel):
    p=Path(rel)
    if p.is_absolute() or not p.parts or any(v in ("..",".") or ":" in v or "\\" in v for v in p.parts):raise A.PipelineError("Invalid executable path")
    root=Path(root).resolve();q=root/p
    if not q.resolve().is_relative_to(root) or q.is_symlink() or any(v.is_symlink() for v in q.parents if v!=root):raise A.PipelineError("Linked executable path")
    return q

def pack(directory,rows,packer,progress,configuration=None,*,canonical_config=True,extra_configuration=None):
    from .game_coverage import _run
    from .bridge_xemu import _packer
    tool,kind=_packer(packer,None)
    if kind!="xdvdfs":raise A.PipelineError("xdvdfs is needed to verify all packed executables")
    out=directory/"test.iso"
    try:
        progress("Building complete test disc…")
        _run([str(tool),"pack",str(directory/"game"),str(out)])
        if not out.is_file() or out.stat().st_size<2048:raise A.PipelineError("Disc output missing")
        with tempfile.TemporaryDirectory(prefix="verify-",dir=directory) as td:
            for i,r in enumerate(rows):
                check=Path(td)/str(i)
                _run([str(tool),"copy-out",str(out),r["path"],str(check)])
                if A.digest(check)!=r["patched_sha256"]:raise A.PipelineError("Disc executable differs")
            if configuration:
                check=Path(td)/"config.ini"
                _run([str(tool),"copy-out",str(out),configuration["name"],str(check)])
                if check.read_bytes()!=C.verify(directory,configuration,rows if canonical_config else None):raise A.PipelineError("Disc configuration differs")
            if extra_configuration:
                check=Path(td)/"original-config.ini"
                _run([str(tool),"copy-out",str(out),extra_configuration["name"],str(check)])
                if check.read_bytes()!=C.verify(directory/"game",extra_configuration):
                    raise A.PipelineError("Original static disc configuration differs")
        return [out.stat().st_size,out.stat().st_mtime_ns]
    except Exception:
        out.unlink(missing_ok=True);raise

def prepare(folder,s,media,inventory,report_dir,kb_path,packer,progress,stopped):
    from .game_coverage import _safe_tree
    from .media_dependencies import require_copy
    from . import executable_state as E
    folder=Path(folder);media=Path(media);paths=_safe_tree(media)
    E.inventory(folder,s,inventory["members"])
    evidence=R.combined_reports(R.read_reports(report_dir),R.load_shared_cache(report_dir))
    isolation=s.get("multi_isolation")
    recovery=s.get("multi_recovery")
    selected=None;previous=None;parent_dir=None
    if recovery and recovery.get("status")=="ready" and not isolation:
        selected=recovery["target_id"]
        previous_current=recovery["parent"]
        _,previous=verify(folder,{**s,"current":previous_current})
        parent_dir=folder/previous_current["directory"]
        if not any(r.get("target_id")==selected and r["status"]=="patched" for r in previous["members"]):raise A.PipelineError("Recovery target missing")
    elif isolation:
        if not isolation.get("pending"):raise A.PipelineError("No remaining isolation test")
        selected=isolation["pending"][0]
        previous_current=isolation["parent"]
        _,previous=verify(folder,{**s,"current":previous_current})
        parent_dir=folder/previous_current["directory"]
        if not any(r.get("target_id")==selected and r["status"]=="patched" for r in previous["members"]):raise A.PipelineError("Isolation target missing")
    ini_name=C.choose_name(media)
    directory=Path(tempfile.mkdtemp(prefix="test-multi-",dir=folder));rows=[]
    try:
        patches=directory/"patches";patches.mkdir()
        for i,e in enumerate(inventory["members"]):
            if stopped():raise A.PipelineError("Cancelled")
            rel=e["path"];src=safe(media,rel);digest=A.digest(src)
            if e["sha256"] and digest!=e["sha256"]:raise A.PipelineError("Original executable changed")
            target=E.open_target(folder,s,e,digest)
            row={"path":rel,"target_id":target["target_id"],"source_sha256":digest,"patched_sha256":digest,"status":"unchanged","reason":"No eligible patch found"}
            progress(f"Checking executable {i+1} of {len(inventory['members'])}: {src.name}")
            if selected is not None:
                row["reason"]="Original executable retained for isolated test"
                if target["target_id"]==selected:
                    prior=next(r for r in previous["members"] if r.get("target_id")==selected)
                    if prior["source_sha256"]!=digest or prior["path"]!=rel:raise A.PipelineError("Isolation source changed")
                    src_patch=safe(parent_dir/"patches",prior["patch"])
                    if A.digest(src_patch)!=prior["patched_sha256"]:raise A.PipelineError("Stored candidate changed")
                    out=patches/str(i)/"default.xbe";out.parent.mkdir()
                    if recovery and recovery.get("status")=="ready" and not isolation:
                        from . import multi_recovery as MR
                        try:
                            meta,provenance=MR.build(folder,s,previous,prior,src,out,kb_path,evidence,progress,stopped)
                            E.note_candidate(folder,target,meta,"plan:"+meta["plan_sha256"])
                            row.update(status="patched",patched_sha256=meta["patched_sha256"],patch=str(i)+"/default.xbe",
                                       author="XBETune",reason="",configuration=C.binding(rel,meta),recovery=provenance)
                        except (PatchError,OSError,ValueError,RuntimeError,KeyError,TypeError,AttributeError) as exc:
                            if stopped():raise A.PipelineError("Cancelled")
                            row["reason"]="Recovery unavailable: "+str(exc)[:300]
                            for p in out.parent.glob(out.name+"*"):p.unlink()
                        target["last_preparation"]={"status":row["status"],"reason":row["reason"],"development_revision":A.DEVELOPMENT_REVISION}
                        if row["status"]=="patched":row["debug_coverage"]=E.note_debug_coverage(folder,target,row,ini_name)
                        E.save(folder,target);rows.append(row);continue
                    shutil.copy2(src_patch,out)
                    for suffix in (".xbetune-lab.json",".xbetune-patch.json"):
                        side=Path(str(src_patch)+suffix)
                        if side.is_file() and not side.is_symlink():shutil.copy2(side,Path(str(out)+suffix))
                    row.update(status="patched",patched_sha256=prior["patched_sha256"],patch=str(i)+"/default.xbe",author=prior.get("author","XBETune"),reason="")
                    prior_meta=prior.get("configuration")
                    if prior_meta is None:
                        prior_meta=json.loads(Path(str(src_patch)+".xbetune-lab.json").read_text(encoding="utf-8"))
                    row["configuration"]=C.binding(rel,{**prior_meta,"source_sha256":digest,"patched_sha256":prior["patched_sha256"]})
            elif e["valid"]:
                out=patches/str(i)/"default.xbe";out.parent.mkdir()
                try:
                    x=Xbe.load(str(src))
                    from .runtime_io import inspect as runtime_inspect
                    try:target["runtime_preflight"]=runtime_inspect(x,rel,ini_name)
                    except C.ConfigError as exc:target["runtime_preflight"]={"injected":False,"reason":str(exc)}
                    from .cpu_compat import inspect as cpu_inspect
                    target["cpu_compatibility"]=cpu_inspect(x,s["hardware"])
                    E.save(folder,target)
                    if not target["analysis"]:
                        target["analysis"]=E.describe(x,None);E.save(folder,target)
                    meta=choose(x,{**s,"_target_record":target,"_target_folder":folder},out,kb_path,evidence,progress,stopped)
                    if meta:
                        if not any(c["patched_sha256"]==meta["patched_sha256"] for c in target["candidates"]):E.note_candidate(folder,target,meta,"exported:"+meta["patched_sha256"])
                        config=C.binding(rel,meta)
                        row.update(status="patched",patched_sha256=meta["patched_sha256"],patch=str(i)+"/default.xbe",author=meta.get("author","XBETune"),reason="",configuration=config)
                    elif (target.get("analysis") or {}).get("executable_role",{}).get("role")=="probable_launcher":row["reason"]="Launcher preserved; analyse its available destination executables separately"
                except (ValueError,RuntimeError,KeyError,AttributeError) as exc:row["reason"]="Could not develop patch: "+type(exc).__name__
            else:row["reason"]="Could not inspect executable"
            if row["status"]=="patched":
                row["debug_coverage"]=E.note_debug_coverage(folder,target,row,ini_name)
            target["last_preparation"]={"status":row["status"],"reason":row["reason"],"development_revision":A.DEVELOPMENT_REVISION}
            E.save(folder,target)
            rows.append(row)
        if stopped():raise A.PipelineError("Cancelled")
        changed=[r for r in rows if r["status"]=="patched"]
        s["multi_summary"]={"found":len(rows),"patched":len(changed),"missing":len(inventory["missing_targets"])}
        if not changed:
            A.atomic(folder/"multi-results.json",{"members":rows,"missing_targets":inventory["missing_targets"]})
            shutil.rmtree(directory)
            if recovery and recovery.get("status")=="ready" and not isolation:
                s["multi_recovery_history"]={**recovery,"status":"unavailable","reason":next((r["reason"] for r in rows if r["target_id"]==selected),"No eligible reduction")}
                s.pop("multi_recovery",None);s["phase"]="exhausted";s["message"]="No safe diagnostic-led reduction could be generated. Earlier tests are preserved."
            else:s["phase"]="blocked";s["message"]="All available executables checked. No eligible patch found."
            s["development_revision"]=A.DEVELOPMENT_REVISION;A.save(folder,s);return s,None
        sparse=s.get("incremental_output") is True and s["hardware"].get("environment")=="original_xbox"
        by_path={r["path"]:r for r in rows}
        copied_paths=[p for p in paths if p.relative_to(media).as_posix() in by_path] if sparse else paths
        if shutil.disk_usage(directory).free<sum(p.stat().st_size for p in copied_paths)+64*1024*1024:raise A.PipelineError("Not enough space for test files")
        game=directory/"game";game.mkdir()
        if not sparse:
            for base,dirs,_ in os.walk(media,followlinks=False):
                for n in dirs:(game/(Path(base)/n).relative_to(media)).mkdir(parents=True,exist_ok=True)
        for p in copied_paths:
            if stopped():raise A.PipelineError("Cancelled")
            rel=p.relative_to(media).as_posix()
            if p.name.lower().endswith((".xbetune-lab.json",".xbetune-patch.json",".xbetune-xiso.json")):continue
            if p.is_symlink() or not p.is_file():raise A.PipelineError("Original file changed")
            dest=game/rel;dest.parent.mkdir(parents=True,exist_ok=True);r=by_path.get(rel)
            shutil.copy2(safe(patches,r["patch"]) if r and r["status"]=="patched" else p,dest)
            if r and (A.digest(p)!=r["source_sha256"] or A.digest(dest)!=r["patched_sha256"]):raise A.PipelineError("Executable copy differs")
        if sparse:
            from .media_dependencies import require_virtual
            require_virtual(media,{r["path"].casefold():safe(game,r["path"]) for r in changed},baseline_confirmed=A.confirmed_baseline(s))
        else:require_copy(game,media,changed_executables={r["path"].casefold() for r in changed})
        configuration=C.write(directory,rows,media,name=ini_name,hardware=s["hardware"])
        C.copy(directory,game,configuration)
        manifest={"configuration":configuration,"schema":"xbetune-multi-test-v1","stage":STAGE,"source_sha256":s["source_sha256"],"members":rows,"missing_targets":inventory["missing_targets"],"quality":"UNVERIFIED"}
        if sparse:
            from .incremental_output import multi
            manifest["incremental"]=multi(directory,rows,configuration)
        if selected is not None:
            manifest["isolated_target"]=selected;manifest["parent_bundle_sha256"]=previous_current["sha256"]
            if recovery and recovery.get("status")=="ready" and not isolation:manifest["diagnostic_recovery"]=True
        elif len(changed)==1:manifest["isolated_target"]=changed[0]["target_id"]
        A.atomic(directory/"bundle.json",manifest);key=A.digest(directory/"bundle.json")
        c={"directory":directory.name,"key":"multi:"+key,"sha256":key,"title":"Whole-game patch test","author":"Multiple executable candidates","disc":"","game_folder":"game","media_pending":False,"media_note":"Start the game normally. Check menus and the gameplay you normally launch."}
        if selected is not None:
            c["media_note"]="Testing one change separately after the combined test failed. Start the game normally and check the same gameplay."
            c["isolation_target"]=selected
            if manifest.get("diagnostic_recovery"):
                c["diagnostic_recovery"]=True;c["title"]="Isolated graphics-memory experiment"
                c["media_note"]=f"Graphics-memory experiment {len(recovery.get('attempts',[]))+1}/3. Testing one independent setting reduction. Check the same gameplay and report the result."
        if sparse:
            c.pop("game_folder",None);c["incremental"]=manifest["incremental"]
            c["media_note"]="Changed files only. Copy them over a separate existing working game folder, preserving their original paths. Restore original XBEs before each independent test. Launch the game normally. Optional backed-up FTP replacement is available for linked executables."
        if s["hardware"].get("environment")!="original_xbox":
            if packer:
                try:c["disc_stamp"]=pack(directory,rows,packer,progress,configuration);c["disc"]="test.iso"
                except Exception:c["media_note"]+=" Disc creation failed; complete game folder available."
            else:c["media_note"]+=" Configure xdvdfs to build a test disc."
        s["current"]=c;s["phase"]="test";s["development_revision"]=A.DEVELOPMENT_REVISION;A.save(folder,s);return s,None
    except Exception:
        shutil.rmtree(directory,ignore_errors=True);raise

def verify(folder,s):
    c=s["current"];d=c["directory"]
    if Path(d).name!=d or not d.startswith("test-multi-"):raise A.PipelineError("Invalid test folder")
    directory=Path(folder)/d;mp=directory/"bundle.json"
    if mp.is_symlink() or mp.stat().st_size>4*1024*1024 or A.digest(mp)!=c["sha256"] or c["key"]!="multi:"+c["sha256"]:raise A.PipelineError("Bundle changed")
    m=json.loads(mp.read_text(encoding="utf-8"))
    if m.get("schema")!="xbetune-multi-test-v1" or m.get("stage")!=STAGE or m.get("source_sha256")!=s["source_sha256"]:raise A.PipelineError("Bundle identity differs")
    for r in m["members"]:
        if A.digest(safe(directory/"game",r["path"]))!=r["patched_sha256"]:raise A.PipelineError("Test executable changed: "+r["path"])
    if m.get("configuration"):
        C.verify(directory,m["configuration"],m["members"])
        C.verify(directory/"game",m["configuration"],m["members"])
    if m.get("incremental"):
        from .incremental_output import verify_multi
        if c.get("incremental")!=m["incremental"]:raise A.PipelineError("Changed-file manifest differs")
        verify_multi(directory,m["members"],m["configuration"],m["incremental"])
    if c.get("disc"):
        st=(directory/"test.iso").stat()
        if c.get("disc_stamp")!=[st.st_size,st.st_mtime_ns]:raise A.PipelineError("Test disc changed")
    return directory/"game"/next(r["path"] for r in m["members"] if r["path"].casefold()=="default.xbe"),m

def record(folder,s,outcome,obs):
    _,m=verify(folder,s);c=s["current"]
    r={"schema":"xbetune-multi-observation-v1","report_id":R.sha256((s["id"]+":"+c["key"]).encode()).hexdigest()[:32],"outcome":outcome,"hardware":s["hardware"],"observation":obs,"bundle":m,"scope":"combined_game_test_not_individual_executable_evidence"}
    from .running_xbe import preserved_history
    # Keep the last bounded, nonauthorising read-only observations with
    # the *finished* test bundle. The session's current copy is cleared
    # below, so leaving the history only there would silently lose it.
    r["running_xbe_observations"]=preserved_history(c)
    r["running_xbe_memory_or_gameplay_verified"]=False
    r["companion_identity_verified"]=False
    from . import executable_state as E
    E.observe(folder,s,m,r)
    from . import multi_refinement as F
    leads,warnings=F.collect(folder,s,m)
    # Diagnostic records are separate local observations of a different
    # instrumented revision. They cannot populate the individual outcome.
    try:F.persist(folder,s,leads)
    except (OSError,ValueError,KeyError,TypeError,RuntimeError) as exc:
        warnings.append("Could not persist local diagnostic leads: "+str(exc)[:200])
    r["diagnostic_investigations"]=[v for v in leads.values()]
    r["diagnostic_warnings"]=warnings[:16]
    A.atomic(Path(folder)/c["directory"]/"observation.json",r)
    s["multi_result"]={"directory":c["directory"],"outcome":outcome,"report_id":r["report_id"],
                       "running_xbe_checks_saved":len(r["running_xbe_observations"])}
    s["current"]=None;s["phase"]="complete" if outcome=="works" else "exhausted"
    s["message"]="Combined test result saved. Individual executable compatibility remains unverified." if outcome=="works" else "Combined test did not pass. Original game unchanged; individual patch manifest and observation saved for investigation."
    isolation=s.get("multi_isolation")
    from . import multi_recovery as MR
    if c.get("diagnostic_recovery"):
        q=s.get("multi_recovery")
        if not q or not m.get("diagnostic_recovery") or c.get("isolation_target")!=q["target_id"] or m.get("parent_bundle_sha256")!=q["parent"]["sha256"]:
            raise A.PipelineError("Recovery test identity differs")
        finished,retry=MR.completed_attempt(q,c,m,outcome,r["report_id"])
        if retry:
            s["multi_recovery"]=finished;s["phase"]="prepare"
            s["message"]="Preparing a different isolated graphics-memory variant from the original parent. Earlier tests remain available."
        else:
            s["multi_recovery_history"]=finished
            s.pop("multi_recovery",None)
            s["message"]="Diagnostic-led experiment results saved. Individual compatibility remains unverified."
        A.save(folder,s);return r
    q=MR.request(s,m,leads,outcome,c)
    if q:s["multi_recovery"]=q
    if isolation:
        target=c.get("isolation_target")
        if not isolation["pending"] or target!=isolation["pending"][0] or m.get("isolated_target")!=target:raise A.PipelineError("Isolation result identity differs")
        isolation["completed"].append({"target_id":target,"outcome":outcome,"directory":c["directory"],"report_id":r["report_id"]})
        isolation["pending"].pop(0)
        if isolation["pending"]:
            s["phase"]="prepare";s["message"]="Preparing the next individual change."
        else:
            s["phase"]="exhausted";s["message"]="Individual change tests finished. Results are saved separately for each executable. Whether each executable actually ran remains unverified."
            s["multi_isolation_history"]=isolation;s.pop("multi_isolation")
    elif outcome!="works":
        changed=[v["target_id"] for v in m["members"] if v["status"]=="patched" and v.get("target_id")]
        if len(changed)>1:
            changed=F.order(changed,leads)
            # Bounded automatic isolation. No assumption that a failure belongs
            # to a specific member; start each variant from all original files.
            s["multi_isolation"]={"parent":dict(c),"pending":changed[:A.MAX_TESTS],"completed":[],"remaining_unattempted":max(0,len(changed)-A.MAX_TESTS)}
            s["phase"]="prepare";s["message"]="The combined test failed. XBETune will check changes separately."
            if any(F.rank(leads.get(tid)) for tid in changed):s["message"]+=" Local diagnostic observations prioritize the order, not the outcome."
    if s.get("multi_recovery",{}).get("status")=="queued" and not s.get("multi_isolation"):
        s["multi_recovery"]["status"]="ready";s["phase"]="prepare";s["message"]="Preparing a bounded series of isolated graphics-memory experiments from matching local diagnostic evidence."
    A.save(folder,s);return r
