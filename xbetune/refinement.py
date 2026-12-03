"""Bounded, baseline-gated adaptive retesting. Trace evidence is not a gameplay oracle."""
from dataclasses import replace
from pathlib import Path
import json,tempfile
from . import test_lab,reports

def trace_score(obs):
    if obs.get("exited_before_timeout") or obs.get("log_truncated"):return None
    state=obs.get("state")
    return {"only_smaller_surfaces_observed":1,"target_sized_surface_observed":2}.get(state)

def refine(xbe,res,profile,target,folder,evaluate,*,budget=12,stopped=lambda:False,progress=lambda s:None):
    """Run baseline, then evidence-backed variants, then dependency-safe minimisation.
    evaluate(record) packs and runs a test; it returns the actual trace observation.
    Only target-surface observations are optimised; no automatic gameplay success.
    """
    if not 2<=budget<=30:raise ValueError("Retest budget must be 2–30")
    folder=Path(folder).resolve(strict=True)
    if xbe.path:
        source=Path(xbe.path).resolve().parent
        if folder==source or source in folder.parents:raise ValueError("Use a folder outside original media")
        if xbe.sha256()!=reports.sha256(Path(xbe.path).read_bytes()).hexdigest():raise ValueError("Source XBE changed")
    session=Path(tempfile.mkdtemp(prefix="refinement-",dir=folder))
    history=[];seen=set();best=None;best_score=-1;reason="budget exhausted"
    config=dict(target=target,ram_mb=min(profile.ram_mb,128),cable=profile.cable,active_mode="auto")
    def persist():
        (session/"refinement.json").write_text(json.dumps({"schema":"xbetune-refinement-v1","source_sha256":xbe.sha256(),"history":history,"best":best[1]["output"] if best else None,"status":reason,"gameplay_verified":False},indent=2),encoding="utf-8")
    def run(record):
        progress(record["stage"])
        try:obs=evaluate(record)
        except Exception as e:obs={"state":"test_error","error":str(e),"exited_before_timeout":True}
        history.append({"record":record,"observation":obs,"score":trace_score(obs)})
        persist()
        return obs
    try:
        base_dir=session/"baseline";base_dir.mkdir();out=base_dir/"default.xbe";out.write_bytes(bytes(xbe.data))
        h=xbe.sha256();manifest=base_dir/"default.xbe.xbetune-lab.json"
        manifest.write_text(json.dumps({"schema":"xbetune-lab-v1","stage":"baseline","source_sha256":h,"patched_sha256":h,"output_filename":out.name,"target_resolution":list(target),"tests":[]},indent=2),encoding="utf-8")
        base={"stage":"baseline","output":str(out),"manifest":str(manifest),"sha256":h,"profile":profile.to_json(),"target":list(target)}
        if stopped():reason="cancelled";return history
        baseline=run(base)
        if trace_score(baseline) is None:
            reason="baseline inconclusive; no automatic comparison";return history
        queue=list(test_lab.experiments(res,**config))
        queue+=test_lab.memory_recovery_variants(xbe,res,**config)
        queue=[c for c in queue if c.ready]
        while queue and len(history)<budget and not stopped():
            candidate=queue.pop(0);key=reports.plan_hash(candidate.recipes)
            if key in seen:continue
            seen.add(key)
            if test_lab.preflight(xbe,res,candidate)[0]:continue
            sub=Path(tempfile.mkdtemp(prefix="variant-",dir=session))
            record=test_lab.save_experiment(xbe,res,candidate,sub/"default.xbe",ram_mb=config["ram_mb"],active_mode="auto",cable=profile.cable)
            record.update(stage=candidate.key,profile=profile.to_json(),target=list(target))
            obs=run(record);score=trace_score(obs)
            if score is not None and (score>best_score or score==best_score and best and len(candidate.recipes)<len(best[0].recipes)):
                best=(candidate,record);best_score=score
                if score==2:
                    # Try smaller plans only after target-size events; retain atomic dependencies.
                    queue=reports.reduced_variants(candidate,xbe,res)+queue
            persist()
        reason="cancelled" if stopped() else "budget exhausted" if len(history)>=budget else "no further eligible variants"
        return history
    finally:persist()


def refine_known(xbe,match,profile,target,folder,evaluate,*,external=False,budget=12,stopped=lambda:False,progress=lambda s:None):
    """Test only exact upstream supported combinations, with verified retail baseline."""
    from . import hd_catalog as hd
    from .beginner_patch import recommended_key
    if not 2<=budget<=30:raise ValueError("Retest budget must be 2–30")
    if bytes(xbe.data)!=match.original:raise ValueError("Open the original retail XBE for baseline-first retesting")
    folder=Path(folder).resolve(strict=True)
    if xbe.path:
        src=Path(xbe.path).resolve()
        if folder==src.parent or src.parent in folder.parents:raise ValueError("Use a folder outside original media")
        if src.read_bytes()!=match.original:raise ValueError("Original file changed")
    session=Path(tempfile.mkdtemp(prefix="refinement-hd-",dir=folder))
    history=[];best=None;best_score=-1;seen=set();reason="starting"
    g=match.game;base_key="0"*len(g["options"])
    eligible=lambda k: k in g["combos"] and (not external or all(o["id"]!="overlay" or bit=="0" for o,bit in zip(g["options"],k)))
    def persist():
        (session/"refinement.json").write_text(json.dumps({"schema":"xbetune-refinement-v1","source_sha256":xbe.sha256(),"author":hd.AUTHOR,"source_revision":hd.REVISION,"history":history,"best":best[1]["output"] if best else None,"status":reason,"gameplay_verified":False},indent=2),encoding="utf-8")
    def run(key):
        sub=Path(tempfile.mkdtemp(prefix="variant-",dir=session));out=sub/"default.xbe"
        meta=hd.export(match,key,out)
        rec={"stage":"baseline" if key==base_key else "mulzoffh-"+key,"output":str(out),"manifest":str(out)+".xbetune-lab.json","sha256":meta["patched_sha256"],"profile":profile.to_json(),"target":list(target)}
        progress(rec["stage"])
        try:obs=evaluate(rec)
        except Exception as e:obs={"state":"test_error","error":str(e),"exited_before_timeout":True}
        history.append({"record":rec,"observation":obs,"score":trace_score(obs),"option_key":key});persist()
        return rec,trace_score(obs)
    try:
        if stopped():reason="cancelled";return history
        _,score=run(base_key);seen.add(base_key)
        if score is None:reason="baseline inconclusive; no automatic comparison";return history
        preferred=recommended_key(match,external)
        queue=([preferred] if eligible(preferred) and preferred!=base_key else [])+[k for k in g["combos"] if k!=base_key and eligible(k)]
        while queue and len(history)<budget and not stopped():
            key=queue.pop(0)
            if key in seen:continue
            seen.add(key)
            rec,score=run(key)
            if score is not None and (score>best_score or score==best_score and best and key.count("1")<best[0].count("1")):
                best=(key,rec);best_score=score
                if score==2:queue=[k for k,_ in reports.known_alternatives(g,key,external) if k not in seen]+queue
            persist()
        reason="cancelled" if stopped() else "budget exhausted" if len(history)>=budget else "no further supported combinations"
        return history
    finally:persist()
