"""Isolate recognized graphics-memory reductions before HD. No arbitrary heap
writes, changes to dimensions or simulation timing, or claimed measured gains."""
from dataclasses import replace
import struct
from pathlib import Path
from .patch import PatchError
from . import reports as R,test_lab as lab
from .runtime_graphics import checked_session

STAGE="original-mode-memory-optimization"
PREFIX="memory-opt:"
from .memory_trial_policy import MAX_TRIALS,eligible,terminal,budget

def edits(recipes):
    return {(r.va,r.expected,r.new) for r in recipes}

def isolate(x,res,base,variant):
    from .research_patch import _checked_immediate
    from .plan import MSAA_CODES
    if not base.ready or not variant.ready or not edits(base.recipes)<edits(variant.recipes):return None
    if lab.preflight(x,res,variant)[0]:return None
    extra=[r for r in variant.recipes if (r.va,r.expected,r.new) not in edits(base.recipes)]
    if not extra or len(extra)>16:return None
    fields={}
    for finding in res.findings:
        if finding.category!="resolution_setup" or not finding.data.get("linked"):continue
        d=finding.data
        if (d.get("width"),d.get("height"))!=(640,480):continue
        for site in d.get("sites",()):
            role=site.get("role")
            if role not in ("BackBufferCount","MultiSampleType") or not _checked_immediate(x,site):continue
            old=site.get("imm")
            if type(old)!=int or d.get("fields",{}).get(role)!=old:continue
            fields.setdefault(site["imm_va"],set()).add((role,old))
    kinds=set()
    for r in extra:
        if len(r.expected)!=4 or len(r.new)!=4 or x.read_va(r.va,4)!=r.expected:return None
        candidates=fields.get(r.va,set())
        if len(candidates)!=1:return None
        role,old=next(iter(candidates));new=struct.unpack("<I",r.new)[0]
        if r.expected!=struct.pack("<I",old):return None
        if role=="BackBufferCount":
            if not 1<=new<old<=3:return None
        else:
            samples={MSAA_CODES[k]:n for k,n in (("none",1),("2x",2),("4x",4),("9x",9))}
            if old not in samples or new not in samples or samples[new]>=samples[old]:return None
        kinds.add(role)
    key=R.plan_hash(extra);ids={r.id for r in extra}
    if any(set(r.conflicts_with)&ids for r in extra):return None
    recipes=tuple(replace(r,group="prehd-memory-"+key[:12],category="original-mode graphics memory",
                    depends_on=sorted(ids-{r.id}),conflicts_with=[]) for r in extra)
    exp=replace(variant,key=STAGE,title="Original-resolution memory and GPU optimization",
        description="Reduce identified graphics memory costs without changing resolution.",
        target=(640,480),recipes=recipes,touched=tuple(sorted(kinds)),
        warnings=("Experimental buffer/MSAA reduction. Check menus, FMV, HUD, gameplay and transitions. No measured memory or speed gain yet.",),
        evidence=("Derived from validated HD memory variant; only original-mode buffer count/MSAA immediates changed.",),
        estimated_color_savings_bytes=None,estimated_depth_savings_bytes=None)
    if lab.preflight(x,res,exp)[0]:return None
    return exp

def proposals(x,res,ram,s=None):
    from .native_mode_candidate import candidate
    from .memory_recovery import variants
    errors=[];result={}
    def attempt(name,fn):
        try:return fn()
        except (PatchError,ValueError,AttributeError,KeyError,TypeError,RuntimeError,IndexError) as exc:
            errors.append({"method":name,"reason":str(exc)[:200]});return []
    def variants_from_display():
        base=lab.experiments(res,ram_mb=ram,active_mode="auto",cable="component")[0]
        return [(base,v) for v in lab.memory_recovery_variants(x,res,ram_mb=ram,cable="component")]
    def variants_from_native():
        native=candidate(x,res,ram_mb=ram,target=(1280,720))
        return [(native,v) for _,v in variants(x,res,native)] if native else []
    for base,variant in attempt("display variants",variants_from_display)+attempt("native variants",variants_from_native):
        exp=attempt("isolate graphics memory",lambda:isolate(x,res,base,variant))
        if not exp:continue
        row=result.setdefault(R.plan_hash(exp.recipes),{"experiment":exp,"hd_plans":[]})
        h=R.plan_hash(variant.recipes)
        if h not in row["hd_plans"]:row["hd_plans"].append(h)
    from .pushbuffer_recovery import candidates as pushbuffer_candidates
    methods=[("original-mode graphics",lambda:original_mode_candidates(x,res)),("GPU command ring",lambda:pushbuffer_candidates(x,res))]
    if s is not None:
        from .runtime_refinement import arena_trials
        from .tagged_pool_recovery import candidates as pool_candidates
        from .fmv_format_trial import eligible as fmv_candidates
        methods.extend((("linear arenas",lambda:arena_trials(x,res,s)),("tagged root pools",lambda:pool_candidates(x,res,s)),("native FMV textures",lambda:fmv_candidates(x,res,s))))
    counts={}
    for name,fn in methods:
        rows=attempt(name,fn);counts[name]=len(rows)
        for exp in rows:result.setdefault(R.plan_hash(exp.recipes),{"experiment":exp,"hd_plans":[]})
    if s is not None and isinstance(s.get("memory_preparation"),dict):
        s["memory_preparation"]["optimization_method_counts"]=counts
        s["memory_preparation"]["optimization_method_errors"]=errors
    for row in result.values():
        e=row["experiment"]
        # Exact original-relative edit addresses identify the same mutation
        # family across smaller trials, independent of generated group IDs.
        row["family"]="sites:"+",".join(f"{r.va:x}:{len(r.new)}" for r in sorted(e.recipes,key=lambda r:r.va))
        if "arena_capacity" in e.touched or "tagged_pool_capacity" in e.touched:
            cut=max(struct.unpack("<I",r.expected[-4:])[0]-struct.unpack("<I",r.new[-4:])[0] for r in e.recipes)
            row["retry_rank"]=-cut
            if "tagged_pool_capacity" in e.touched:
                row["capacity_cut_bytes"]=cut
                row["measured_capacity_ladder"]=True
    return sorted(result.values(),key=lambda v:(0 if set(v["experiment"].touched)&{"arena_capacity","tagged_pool_capacity"} else 1,v.get("retry_rank",0),len(v["experiment"].touched),len(v["experiment"].recipes),R.plan_hash(v["experiment"].recipes)))

def prepare(folder,s,x,res,media,inventory,packer,progress,stopped,*,diagnostic_helper=None):
    from . import auto_pipeline as A,patch_config as C
    import tempfile,shutil
    m=s["memory_preparation"]
    if m.get("optimization_status") in ("tested_working","no_supported_optimization","trials_exhausted"):return False
    tried=m.setdefault("optimization_trials",[])
    if len(tried)>=budget(m):
        m["optimization_status"]=terminal(tried);A.save(folder,s);return False
    progress("Preparing original-resolution memory and GPU optimization…")
    try:rows=proposals(x,res,s["hardware"]["ram_mb"],s)
    except (PatchError,ValueError,AttributeError,KeyError,TypeError,RuntimeError) as exc:
        rows=[];m["optimization_blocker"]=str(exc)[:240]
    m["optimization_candidate_count"]=len(rows)
    from .memory_trial_policy import effective_trials
    from .research_scheduler import memory_family_preferences,audit
    preferences=memory_family_preferences(rows,s)
    for row in eligible(rows,effective_trials(m,s.get("history",[]),s.get("qualification_results",[])),R.plan_hash,family_preferences=preferences):
        exp=row["experiment"];key=R.plan_hash(exp.recipes)
        if any(t["plan_sha256"]==key for t in tried):continue
        if stopped():return False
        directory=Path(tempfile.mkdtemp(prefix="test-prehd-memory-",dir=folder));out=directory/"default.xbe"
        try:
            errors,_=lab.preflight(x,res,exp)
            if errors:raise PatchError("; ".join(errors))
            trial=checked_session(x,exp.recipes);sha=trial.xbe.sha256()
            if "arena_capacity" in exp.touched:
                from .runtime_refinement import verify_reduced_arenas
                verify_reduced_arenas(x,res,trial.xbe,exp.recipes,stopped=stopped)
            meta={"schema":"xbetune-lab-v1","stage":STAGE,"stage_title":exp.title,
                  "source_sha256":x.sha256(),"patched_sha256":sha,"output_filename":out.name,
                  "target_resolution":[],"quality":"UNVERIFIED","tests":[],"plan_sha256":key,
                  "source_revision":"development-revision-"+str(A.DEVELOPMENT_REVISION),
                  "patch_ids":[r.id for r in exp.recipes],"patch_groups":[{"id":r.id,"category":r.category,"group":r.group} for r in exp.recipes],
                  "evidence":list(exp.evidence),"warnings":list(exp.warnings),
                  "original_mode_optimization":{"settings":list(exp.touched),"matching_hd_plans":row["hd_plans"],"family":row["family"],"capacity_cut_bytes":row.get("capacity_cut_bytes"),"physical_recovery_verified":False}}
            out.write_bytes(trial.xbe.data)
            A.atomic(Path(str(out)+".xbetune-patch.json"),trial.journal())
            A.atomic(Path(str(out)+".xbetune-lab.json"),meta)
            path=inventory["members"][0]["path"]
            cfg=C.write(directory,[C.single_row(path,meta)],media,name=C.choose_name(media),hardware=s["hardware"])
            from .native_continuation import physical_supported
            if "fmv_native_format" in exp.touched and physical_supported(s):
                from .fmv_native_pair import prepare as prepare_pair
                try:
                    progress("Preparing optional matched native FMV memory captures…")
                    pair=prepare_pair(x,res,exp,directory/"fmv-memory-pair",helper=diagnostic_helper,stopped=stopped)
                    meta["fmv_memory_pair"]={"directory":"fmv-memory-pair",**pair}
                    A.atomic(Path(str(out)+".xbetune-lab.json"),meta)
                except (PatchError,ValueError,OSError,KeyError,TypeError,AttributeError,RuntimeError) as exc:
                    m["fmv_memory_pair_blocker"]=str(exc)[:240]
                else:m.pop("fmv_memory_pair_blocker",None)
            if stopped():shutil.rmtree(directory);return False
        except (PatchError,C.ConfigError,ValueError,OSError) as exc:
            shutil.rmtree(directory,ignore_errors=True);m["optimization_blocker"]=str(exc)[:240];continue
        s["current"]={"directory":directory.name,"key":PREFIX+key,"sha256":sha,"title":exp.title,"author":"XBETune","disc":"",
            "media_pending":bool(media),"media_note":"Original-resolution memory-only test; no overlay or HD edits. Complete a sequence/level transition, not just menu and gameplay; report unavailable stages as untested. If you can see free RAM, note intro FMV minimum, main menu, gameplay, transitions and after the video separately. Whole-MiB display readings cannot resolve sub-MiB savings.",
            "configuration":cfg,"configuration_path":path}
        if "fmv_native_format" in exp.touched:
            s["current"]["media_note"]="Movie-only format experiment at original resolution. Play the same in-game cinematic to the end, check colours, audio and gameplay afterward. Mark Gameplay and Cinematic playback in the existing checklist only if tested. Unchecked playback will remain unqualified."
        if meta.get("fmv_memory_pair"):
            s["current"]["fmv_memory_pair"]=meta["fmv_memory_pair"]
            s["current"]["media_note"]+=" Optional: compare memory using the paired diagnostics in More test options. The ordinary test remains available."
        if "fmv_native_format" in exp.touched:s["current"]["fmv_playback_required"]=True
        m["research_scheduling"]=audit(s,key,family_preferences=preferences)
        s["phase"]="test";m["optimization_status"]="awaiting_original_mode_test";s["development_revision"]=A.DEVELOPMENT_REVISION
        A.save(folder,s)
        if media or (s.get("incremental_output") is True and s["hardware"].get("environment")=="original_xbox"):
            A.prepare_media(folder,s,media,out,meta,packer,progress,stopped)
        return True
    m["optimization_status"]=terminal(tried)
    if not tried:m.setdefault("optimization_blocker","No structurally eligible original-mode arena or graphics-memory reduction could be isolated.")
    A.save(folder,s)
    return False

def record(folder,s,report_dir,meta,obs):
    from . import auto_pipeline as A
    m=s["memory_preparation"];c=s["current"];key=meta["plan_sha256"]
    if c["key"]!=PREFIX+key or meta.get("stage")!=STAGE or meta.get("target_resolution")!=[] or m.get("optimization_status")!="awaiting_original_mode_test":raise PatchError("Invalid original-mode optimization result")
    if "fmv_native_format" in meta.get("original_mode_optimization",{}).get("settings",[]):
        from .fmv_format_trial import outcome
        obs=outcome(s,obs)
    r=R.manifest_report(meta,obs,s["hardware"],{"title_id":s["title_id"]})
    R.bind_configuration(r,c["configuration"],c["configuration_path"])
    r["report_id"]=R.sha256((s["id"]+":"+c["key"]).encode()).hexdigest()[:32]
    dest=Path(report_dir)/(r["report_id"]+".json")
    if dest.exists():
        import json
        old=json.loads(dest.read_text(encoding="utf-8"))
        if not R.valid(old) or any(old.get(k)!=r.get(k) for k in ("source_sha256","patched_sha256","outcome","configuration_identity")):raise PatchError("Conflicting optimization report")
        r=old
    else:R.store(report_dir,r)
    info=meta["original_mode_optimization"]
    row={"plan_sha256":key,"patched_sha256":c["sha256"],"directory":c["directory"],"outcome":obs["outcome"],
         "report_id":r["report_id"],"matching_hd_plans":info["matching_hd_plans"],"settings":info["settings"],"family":info.get("family"),"capacity_cut_bytes":info.get("capacity_cut_bytes")}
    if info.get("settings")==["fmv_native_format"]:
        from .fmv_retention import receipt
        evidence=receipt(s,meta,obs,r)
        if evidence:row["fmv_compatibility"]=evidence
    if not any(t["plan_sha256"]==key for t in m["optimization_trials"]):m["optimization_trials"].append(row)
    if r["report_id"] not in s["reports"]:s["reports"].append(r["report_id"])
    m["optimization_status"]="continue_trials" if len(m["optimization_trials"])<budget(m) else terminal(m["optimization_trials"])
    m["working_optimization_count"]=sum(t.get("outcome")=="works" for t in m["optimization_trials"])
    m["optimization_note"]=("Original-resolution graphics-memory optimization reported working; physical RAM gain and FPS improvement are not measured." if obs["outcome"]=="works" else "Original-resolution optimization failed; retain original settings or test another supported variant.")
    s["current"]=None;s["phase"]="prepare";A.save(folder,s)
    return r

def hd_preferences(s):
    from .refinement_policy import trials
    from .memory_trial_policy import retained_working
    rows=trials(s)
    retained=retained_working(rows)
    good={h for t in retained for h in t.get("matching_hd_plans",[]) if R.hashval(h)}
    bad={h for t in rows if t not in retained for h in t.get("matching_hd_plans",[]) if R.hashval(h)}
    return {"plan:"+h for h in good},{"plan:"+h for h in bad-good}


def original_mode_candidates(x,res):
    """Independent SD memory trials: no HD parent is required."""
    from .research_patch import _checked_immediate
    from .patch import Recipe
    from .memory_recovery import SAMPLE_COUNTS
    from .render_dependencies import inventory, compatibility
    displays=[f.data for f in res.findings if f.category=="resolution_setup" and
              (f.data.get("linked") or any(v.get("symbol_confirmed") for v in f.data.get("ltcg_display_leads",[])))]
    # Coordinated original-mode trials may cover multiple independently
    # recovered creation/reset requests, but never a guessed branch or a
    # partially recognized group of presentation fields.
    if not displays or len(displays)>8:return []
    size=(displays[0].get("width"),displays[0].get("height"))
    if size not in ((640,480),(720,480),(640,576),(720,576)) or any(
        (d.get("width"),d.get("height"))!=size or d.get("guard") or d.get("branch_group") is not None for d in displays):return []
    observed=inventory(res)
    if observed.get("truncated"):return []
    out=[]
    for role in ("BackBufferCount","MultiSampleType"):
        records={}
        for d in displays:
            sites=[v for v in d.get("sites",[]) if v.get("role")==role]
            old=d.get("fields",{}).get(role)
            if len(sites)!=1 or type(old)!=int or old!=sites[0].get("imm") or not _checked_immediate(x,sites[0]):break
            if role=="BackBufferCount":
                if old not in (1,2,3):break
                new=max(1,old-1)
            else:
                if SAMPLE_COUNTS.get(old,0)<1:break
                from .plan import MSAA_CODES
                new=MSAA_CODES["none"]
            if compatibility({role:old},{role:new},observed):break
            raw=struct.pack("<I",old);va=sites[0]["imm_va"]
            if x.read_va(va,4)!=raw or (va in records and records[va]!=(old,new)):break
            records[va]=(old,new)
        else:
            changes=[(va,old,new) for va,(old,new) in sorted(records.items()) if old!=new]
            if not changes:continue
            if any(b<a+4 for (a,_,_),(b,_,_) in zip(changes,changes[1:])):continue
            keys=[f"prehd-independent-{va:x}-{new:x}" for va,old,new in changes]
            rationale="Coordinated checked original-mode presentation parameters; no HD parent required."
            recs=tuple(Recipe(key,"Reduce original-mode "+role,va,struct.pack("<I",old),struct.pack("<I",new),category="original-mode graphics memory",confidence="probable",rationale=rationale,group=keys[0],depends_on=[k for k in keys if k!=key]) for key,(va,old,new) in zip(keys,changes))
            exp=lab.Experiment(STAGE,"Original-resolution "+role+" reduction","Test this memory-cost setting at the unchanged original resolution.","ready",(rationale,),("Experimental; visual quality, gameplay, actual RAM and speed gains unverified.",),recs,"probable",(role,),size)
            if not lab.preflight(x,res,exp)[0]:out.append(exp)
    return out
