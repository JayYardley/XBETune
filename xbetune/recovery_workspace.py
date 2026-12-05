"""Workspace for a guided memory-recovery investigation from an automatic test.

All exports are isolated XBE copies. No implicit deployment, no automatic heap
resize approval, no changes to the automatic test history or source media.
"""
import json
from pathlib import Path
from . import auto_pipeline as A,arena_capacity,arena_multi,arena_resize,heap_reduction as H,paired_pages,stage_probe,combined_hd
from .analysis import Analyzer
from .runtime_graphics import checked_session
from .xbe import Xbe

def eligible(s):
    from .memory_preparation import awaiting
    if awaiting(s):return True
    h=s.get("hardware",{});history=s.get("history",[])
    return (s.get("phase") in ("exhausted","blocked") and s.get("hardware_confirmed") is True and
            h.get("environment")=="original_xbox" and h.get("ram_mb") in (64,128) and h.get("cable")=="component" and
            any(v.get("key")=="baseline" and v.get("outcome")=="works" for v in history) and
            any(v.get("key")!="baseline" and v.get("outcome") in ("black_screen","freeze","crash","slow","fmv") for v in history))

def ranked_arena_choices(x,res,ram_mib,*,include_expanded=False):
    """Rank only supported resize candidates, without claiming unused capacity.

    Before measurements, capacity is merely a theoretical bound. Require the
    exact allocator supported by arena_resize, a page-aligned request, and
    a potential positive reduction after the minimum retained margin.
    """
    from .allocation_lifetime import exact_call
    if type(ram_mib)!=int or ram_mib not in (64,128,256):raise ValueError("Invalid target RAM")
    arenas,limited=arena_capacity.scan(x,res)
    if limited:raise ValueError("Arena discovery incomplete; cannot begin a reduction experiment")
    ranked={}
    for a,pairs in arena_multi.groups(x,res):
        cap=a.capacity
        if a not in arenas or a.ambiguous or not 0<cap<=ram_mib*H.MIB or cap%H.PAGE:continue
        ins=res.disasm_function(a.call)
        i=next((i for i,v in enumerate(ins) if v[0]==a.call),-1)
        if i<1 or i+4>=len(ins) or not exact_call(x,ins[i],165):continue
        if not arena_capacity.adjacent(ins[i-1:i+5],res.branch_destinations,allow_first=True):continue
        upper=min(cap//8,max(0,cap-2*H.MIB))//H.PAGE*H.PAGE
        if upper<H.PAGE:continue
        ranked[pairs[0][0]]=(-upper,-cap,len(pairs),a.call)
    choices=[v for v in arena_multi.suggestions(res,limit=128) if v[2] in ranked]
    if include_expanded:
        placed={v[2] for v in choices}
        for first in ranked:
            if first not in placed:choices.append(("arena_multi","Recognized arena — allocate diagnostic workspace",first,None,None))
    return sorted(choices,key=lambda v:ranked[v[2]])

MAX_ARENAS=4

def active_arena(root,source_sha256):
    root=Path(root);pointer=root/"active-arena.json"
    if not pointer.exists():return root
    if pointer.is_symlink():raise ValueError("Invalid active arena pointer")
    p=H.load_json(pointer)
    name=p.get("directory")
    import re
    if p.get("schema")!="xbetune-active-arena-v1" or p.get("source_sha256")!=source_sha256 or not isinstance(name,str) or not re.fullmatch(r"arena-[0-9a-f]{8}",name):
        raise ValueError("Invalid active arena identity")
    arena=root/name
    if arena.is_symlink() or not arena.is_dir() or not (arena/"arena.xbe.xbetune-probe.json").is_file():
        raise ValueError("Active arena is incomplete")
    return arena

def active_trial(root,source_sha256):
    """Resolve the active arena and trial, retaining legacy workspace paths."""
    root=Path(root)
    multi=root/"multi-heap"
    if multi.exists():
        if multi.is_symlink() or not (multi/"reduced.xbe.xbetune-lab.json").is_file():raise ValueError("Incomplete combined heap trial")
        return multi
    root=active_arena(root,source_sha256);pointer=root/"active-trial.json"
    if not pointer.exists():return root
    if pointer.is_symlink():raise ValueError("Invalid active trial pointer")
    p=H.load_json(pointer)
    name=p.get("directory")
    import re
    if p.get("schema")!="xbetune-arena-trial-v1" or p.get("source_sha256")!=source_sha256 or not isinstance(name,str) or not re.fullmatch(r"trial-[0-9]+",name):
        raise ValueError("Invalid active trial identity")
    trial=root/name
    if trial.is_symlink() or not trial.is_dir() or not (trial/"reduced.xbe.xbetune-lab.json").is_file():
        raise ValueError("Active trial is incomplete")
    return trial

def smaller_trial(plan,current,result,*,complete):
    """Only reduce the aggressiveness after a reproducible comparison failure.

    Never use a failed original, incomplete/unknown-only result, emulation,
    or partial recovery to authorize a different heap trial.
    """
    if complete is not True or result.get("environment")!="original_xbox" or result.get("status")!="compatibility_failure":return None
    rows=result.get("rows",())
    if len(rows)!=2*len(H.STAGES) or not all(r.get("original_outcome")=="works" for r in rows):return None
    if not any(r.get("reduced_outcome") in ("black_screen","freeze","crash","distorted","slow","hud","fmv") for r in rows):return None
    if type(current)!=int or current<=0:return None
    maximum=plan["maximum_trial_reduction_bytes"]
    for divisor in H.TRIAL_DIVISORS:
        n=maximum//divisor//H.PAGE*H.PAGE
        if 0<n<current:return divisor
    return None

def alternate_justified(result,*,complete,smaller_available):
    if complete is not True or result.get("environment")!="original_xbox":return False
    rows=result.get("rows",())
    if len(rows)!=2*len(H.STAGES) or not all(r.get("original_outcome")=="works" for r in rows):return False
    status=result.get("status")
    if status in ("partial_observed_recovery","no_consistent_recovery"):
        return result.get("all_checkpoints_worked") is True
    return status=="compatibility_failure" and not smaller_available and any(r.get("reduced_outcome") in ("black_screen","freeze","crash","distorted","slow","hud","fmv") for r in rows)

def untested_arena(choices,visited):
    if len(visited)>=MAX_ARENAS:return None
    return next((c for c in choices if c[2] not in visited),None)

class Workspace:
    def __init__(self,folder,s,packer="",converter="",*,analysis=None,progress=lambda text:None,stopped=lambda:False):
        if not eligible(s):raise ValueError("Requires original-mode memory preparation or a failed HD test with a working original and compatible hardware")
        self.root=Path(folder).resolve()/"memory-recovery"
        self.ram=s["hardware"]["ram_mb"]
        self.root.mkdir(exist_ok=True)
        p=self.root/"source.xbe"
        with A.source_game(s["source"],packer,converter) as (x,_):
            A.checked_source(s,x)
            if not p.exists():
                with p.open("xb") as f:f.write(x.data)
        self.x=Xbe.load(str(p));A.checked_source(s,self.x)
        if stopped():raise ValueError("Memory investigation cancelled")
        if analysis is not None and getattr(getattr(analysis,"xbe",None),"sha256",lambda:None)()==self.x.sha256():
            self.res=analysis
            progress("Reusing exact original executable analysis")
        else:
            self.res=Analyzer(self.x,symbols=False,learn=False,cancel=stopped,progress=lambda stage,fraction:progress(f"Memory analysis: {stage} ({int(fraction*100)}%)")).run()
        if stopped():raise ValueError("Memory investigation cancelled")
        self.combined=self.root/"combined-720p.xbe"
        self.set_arena(active_arena(self.root,self.x.sha256()))
        self.set_trial(active_trial(self.root,self.x.sha256()))
    def set_arena(self,arena):
        self.arena_root=arena
        self.descriptor=arena/"arena.xbe.xbetune-probe.json"
        self.measurements=arena/"arena-checkpoints.json"
        self.set_trial(active_trial(arena,self.x.sha256()))
    def set_trial(self,trial):
        self.trial=trial
        self.manifest=trial/"reduced.xbe.xbetune-lab.json"
        self.pair=trial/"pair"/"pair.json"
    def prepare_arena(self,*,reviewed=False):
        if reviewed is not True:raise ValueError("Expert verification of unused storage and single-owner arena required")
        choices=ranked_arena_choices(self.x,self.res,self.ram,include_expanded=True)
        if not choices:raise ValueError("No supported multi-writer arena with available diagnostic storage")
        return self.prepare_at(self.arena_root,choices[0])
    def prepare_at(self,arena,choice):
        _,_,call,cave,storage=choice
        parent,res=self.x,self.res
        expanded=cave is None and storage is None
        if expanded:
            from . import probe_workspace
            matches=[(a,p) for a,p in arena_multi.groups(self.x,self.res) if p[0][0]==call]
            if len(matches)!=1:raise ValueError("Arena writer identity changed")
            a,pairs=matches[0]
            n=len(arena_multi.payloads(call,call,a.base,a.cursor,a.end,a.capacity,pairs)[0])
            parent,res,cave,storage=probe_workspace.create(self.x,self.res,arena,"arena",n,arena_multi.size(len(pairs)))
        addresses=(call,cave,storage)
        _,_,_,info=arena_multi.layout(parent,res,*addresses)
        session=checked_session(parent,arena_multi.recipes(parent,res,*addresses))
        output=arena/"arena.xbe"
        descriptor=arena/"arena.xbe.xbetune-probe.json"
        d=stage_probe.descriptor(self.x,session.xbe,output,*addresses,"arena_multi",pair_info=info)
        if expanded:d["expanded_parent_sha256"]=parent.sha256()
        made=[]
        try:
            with output.open("xb") as f:made.append(output);f.write(session.xbe.data)
            for p,data in ((descriptor,d),(arena/"arena.xbe.xbetune-patch.json",session.journal())):
                with p.open("x",encoding="utf-8") as f:made.append(p);json.dump(data,f,indent=2)
            identity=H.source_identity(self.x,self.res,descriptor)
        except Exception:
            for p in reversed(made):p.unlink(missing_ok=True)
            raise
        return identity
    def next_arena_option(self,session_path=None):
        if self.combined.exists() or self.trial.name=="multi-heap":return None
        if session_path is None:
            if self.phase()!="reduce" or self.plan()["status"]!="no_reduction_candidate":return None
        else:
            from . import guided_heap
            session=guided_heap.Session.restore(self.verified_pair(),session_path)
            if not alternate_justified(session.result(),complete=session.current is None,
                                       smaller_available=self.retry_option(session_path) is not None):return None
        # Validate every previous arena against the original, not directory
        # names or saved verdicts. Bound the number of separate investigations.
        from itertools import islice
        dirs=[self.root]+list(islice(self.root.glob("arena-????????"),MAX_ARENAS))
        if len(dirs)>MAX_ARENAS:return None
        visited=set()
        for d in dirs:
            if d.is_symlink():raise ValueError("Invalid arena directory")
            descriptor=d/"arena.xbe.xbetune-probe.json"
            if not descriptor.is_file():raise ValueError("Previous arena descriptor missing")
            ids=H.source_identity(self.x,self.res,descriptor)
            if d!=self.root and d.name!=f"arena-{ids['first_writer']:08x}":raise ValueError("Arena directory identity changed")
            visited.add(ids["first_writer"])
        if len(visited)!=len(dirs):raise ValueError("Duplicate arena investigation")
        return untested_arena(ranked_arena_choices(self.x,self.res,self.ram,include_expanded=True),visited)
    def next_arena(self,session_path=None,*,reviewed=False):
        if reviewed is not True:raise ValueError("Review the new arena diagnostic before exporting")
        choice=self.next_arena_option(session_path)
        if choice is None:raise ValueError("No further untested arena justified by current evidence")
        arena=self.root/f"arena-{choice[2]:08x}"
        arena.mkdir()
        try:
            result=self.prepare_at(arena,choice)
            if session_path is not None:
                with (arena/"previous-comparison.json").open("x",encoding="utf-8") as f:json.dump(H.load_json(session_path),f,indent=2)
            A.atomic(self.root/"active-arena.json",{"schema":"xbetune-active-arena-v1","directory":arena.name,"source_sha256":self.x.sha256()})
        except Exception:
            import shutil
            shutil.rmtree(arena)
            raise
        self.set_arena(arena)
        return result
    def samples(self):
        if not self.measurements.exists():return {}
        obj=H.load_json(self.measurements)
        if obj.get("schema")!="xbetune-recovery-checkpoints-v1" or obj.get("source_sha256")!=self.x.sha256() or not isinstance(obj.get("samples"),dict):
            raise ValueError("Invalid workspace checkpoints")
        return obj["samples"]
    def record(self,stage,sample):
        ids=H.source_identity(self.x,self.res,self.descriptor)
        samples=self.samples()
        if set(samples)!=set(H.STAGES[:len(samples)]) or len(samples)>=len(H.STAGES) or stage!=H.STAGES[len(samples)]:
            raise ValueError("Checkpoint order mismatch")
        from .reports import clean_arena_multi
        c=clean_arena_multi(sample)
        if sample.get("schema")!="xbetune-stage-sample-v1" or sample.get("patched_sha256")!=ids["patched_sha256"] or c is None or c["fault_flags"] or c["peak_observed_bytes"] is None or c["capacity_bytes"]!=ids["capacity_bytes"] or c["writer_count"]!=ids["writer_count"]:
            raise ValueError("Capture does not contain valid matching arena observations")
        t=H._utc(sample.get("utc"))
        if samples:
            prior=samples[H.STAGES[len(samples)-1]]
            if t<=H._utc(prior["utc"]) or c["observations"]<=prior["observations"] or c["peak_observed_bytes"]<prior["peak_observed_bytes"] or any(a<b for a,b in zip(c["writer_observations"],prior["writer_observations"])):
                raise ValueError("No fresh cumulative observation; retry after more gameplay")
        samples[stage]=sample
        A.atomic(self.measurements,{"schema":"xbetune-recovery-checkpoints-v1","source_sha256":self.x.sha256(),"samples":samples})
    def reset_partial(self):
        samples=self.samples()
        if samples and len(samples)<len(H.STAGES):
            # Archive rather than destroy an interrupted run.
            import uuid
            self.measurements.rename(self.measurements.parent/("interrupted-"+uuid.uuid4().hex+".json"))
    def plan(self,**settings):
        return H.plan(H.source_identity(self.x,self.res,self.descriptor),self.samples(),attested=True,ram_mib=self.ram,**settings)
    def reduce(self,*,reviewed=False,**settings):
        return arena_resize.export(self.x,self.res,self.descriptor,self.samples(),self.trial/"reduced.xbe",reviewed=reviewed,attested=True,ram_mib=self.ram,**settings)
    def retry_option(self,session_path):
        from . import guided_heap,heap_comparison
        if self.combined.exists() or self.trial.name=="multi-heap":return None
        ids=heap_comparison.identity(self.x,self.res,self.manifest)
        pair=self.verified_pair()
        session=guided_heap.Session.restore(pair,session_path)
        # Retain the original trial's graphics assumptions, but recalculate
        # limits from exact source-bound arena observations.
        meta=H.load_json(self.manifest)["heap_reduction_plan"]
        settings=meta.get("graphics_assumptions",{})
        if not isinstance(settings,dict) or set(settings)!={"color_bpp","depth_bpp","msaa","back_buffers"}:raise ValueError("Invalid trial assumptions")
        plan=self.plan(**settings)
        current=ids["nominal_reduction_bytes"]
        if session.result()["patched_sha256"]!=ids["patched_sha256"]:raise ValueError("Comparison identity changed")
        divisor=smaller_trial(plan,current,session.result(),complete=session.current is None)
        if divisor is None:return None
        n=plan["maximum_trial_reduction_bytes"]//divisor//H.PAGE*H.PAGE
        trial=self.arena_root/f"trial-{n}"
        if trial.exists():return None
        return divisor,n,settings
    def retry_smaller(self,session_path,*,reviewed=False):
        if reviewed is not True:raise ValueError("Review the isolated follow-up trial before exporting")
        option=self.retry_option(session_path)
        if option is None:raise ValueError("No untested smaller trial justified by this comparison")
        divisor,n,settings=option
        trial=self.arena_root/f"trial-{n}"
        trial.mkdir()
        try:
            result=arena_resize.export(self.x,self.res,self.descriptor,self.samples(),trial/"reduced.xbe",reviewed=True,attested=True,ram_mib=self.ram,trial_divisor=divisor,**settings)
            if result["nominal_reduction_bytes"]!=n:raise ValueError("Trial reduction changed")
            # Keep a local audit copy even if the selected saved session was
            # stored outside the original pair folder.
            with (trial/"previous-comparison.json").open("x",encoding="utf-8") as f:
                json.dump(H.load_json(session_path),f,indent=2)
            A.atomic(self.arena_root/"active-trial.json",{"schema":"xbetune-arena-trial-v1","directory":trial.name,"source_sha256":self.x.sha256()})
        except Exception:
            import shutil
            shutil.rmtree(trial)
            raise
        self.set_trial(trial)
        return result
    def multi_option(self):
        from . import multi_arena as M
        if self.combined.exists() or (self.root/M.DIRECTORY).exists():return None
        return M.choices(self.root,self.x,self.res,self.ram)
    def prepare_multi(self,*,reviewed=False):
        from . import multi_arena as M
        if reviewed is not True:raise ValueError("Review both arena reductions")
        refs=self.multi_option()
        if not refs:raise ValueError("No two eligible independently tested arenas")
        manifest=M.export(self.x,self.res,self.root,refs,reviewed=True)
        self.set_trial(manifest.parent)
        return manifest
    def prepare_pair(self,*,reviewed=False):
        return paired_pages.prepare(self.x,self.res,self.manifest,self.pair.parent,reviewed=reviewed)
    def verified_pair(self):
        return paired_pages.load_pair(self.x,self.res,self.manifest,self.pair)
    def export_hd(self,session_path,*,approved=False):
        return combined_hd.export(self.x,self.res,self.manifest,self.pair,session_path,self.combined,approved=approved)
    def phase(self):
        if self.combined.exists():return "review"
        if self.pair.exists():return "compare"
        if self.manifest.exists():return "pair"
        if self.descriptor.exists():
            return "reduce" if len(self.samples())==len(H.STAGES) else "capture"
        return "prepare"


def promote(folder,s,session_path,packer="",converter="",*,refine=False,progress=lambda t:None,stopped=lambda:False):
    """Recompute the approved combined experiment and queue one normal test.

    The workspace is not itself trusted as an executable source. Reopen
    original media, replay the guided session, and reproduce the output.
    """
    import shutil,tempfile
    from . import guided_heap,test_lab,reports
    from . import combined_refinement as F
    if not (F.eligible(s) if refine else eligible(s)):raise A.PipelineError("Memory recovery is not eligible for this session")
    folder=Path(folder).resolve()
    root=folder/"memory-recovery"
    trial=active_trial(root,s["source_sha256"])
    manifest=trial/"reduced.xbe.xbetune-lab.json"
    pair_path=trial/"pair"/"pair.json"
    expected=root/"combined-720p.xbe"
    if not expected.is_file():raise A.PipelineError("Export the approved combined experiment first")
    with A.source_game(s["source"],packer,converter) as (x,media):
        A.checked_source(s,x)
        from .game_scope import scope
        from . import patch_config as C
        inventory=scope(x,media)
        if inventory.get("multi_executable"):raise A.PipelineError("Combined single-XBE recovery requires a single-executable game")
        config_path=inventory["members"][0]["path"]
        progress("Revalidating memory recovery evidence…")
        res=Analyzer(x,symbols=False).run()
        exp,ram=combined_hd.prepare(x,res,manifest,pair_path,session_path)
        if ram!=s["hardware"]["ram_mb"]:raise A.PipelineError("RAM differs from the automatic session")
        comparison=guided_heap.Session.restore(paired_pages.load_pair(x,res,manifest,pair_path),session_path).result()
        if stopped():return s,res
        key="plan:"+reports.plan_hash(exp.recipes)
        sha=checked_session(x,exp.recipes).xbe.sha256()
        if sha!=A.digest(expected):raise A.PipelineError("Combined output differs from the reviewed workspace experiment")
        if refine:
            parent=next((h for h in s["history"] if h.get("stage")==F.BASE and h.get("key")==key and h.get("sha256")==sha and h.get("outcome") in F.FAILURES),None)
            if parent is None:raise A.PipelineError("No matching failed combined parent in test history")
            directory=parent.get("directory","")
            if Path(directory).name!=directory or not directory.startswith("test-") or A.digest(folder/directory/"default.xbe")!=sha:
                raise A.PipelineError("Previously tested combined executable changed")
            exp=F.choose(F.variants(x,res,manifest,exp,ram),s["history"])
            if exp is None:raise A.PipelineError("No additional validated lean combined variant is available")
            key="plan:"+reports.plan_hash(exp.recipes)
            sha=checked_session(x,exp.recipes).xbe.sha256()
        if any(h.get("key")==key or h.get("sha256")==sha for h in s["history"]):
            raise A.PipelineError("This exact combined candidate was already tested")
        directory=Path(tempfile.mkdtemp(prefix="test-",dir=folder))
        out=directory/"default.xbe"
        try:
            test_lab.save_experiment(x,res,exp,out,ram_mb=ram,active_mode="480p",cable="component")
            mp=Path(str(out)+".xbetune-lab.json");meta=H.load_json(mp)
            if meta["patched_sha256"]!=sha or A.digest(out)!=sha:raise A.PipelineError("Combined export changed")
            meta["heap_recovery_evidence"]={
                "heap_sha256":comparison["patched_sha256"],
                "minimum_observed_delta_bytes":comparison["minimum_observed_delta_bytes"],
                "maximum_observed_delta_bytes":comparison["maximum_observed_delta_bytes"],
                "nominal_reduction_bytes":comparison["nominal_reduction_bytes"],
                "checkpoint_pairs":len(comparison["rows"])}
            A.atomic(mp,meta)
            configuration=C.write(directory,[C.single_row(config_path,meta)],media,name=C.choose_name(media),hardware=s["hardware"])
            if stopped():shutil.rmtree(directory);return s,res
        except Exception:
            shutil.rmtree(directory);raise
        s["current"]={"directory":directory.name,"key":key,"sha256":sha,"title":exp.title,"author":"XBETune","disc":"",
                      "media_pending":bool(media),"media_note":"XBE-only test: use an isolated copy of the complete original game."}
        s["current"].update(configuration=configuration,configuration_path=config_path)
        if not refine:
            s["memory_preparation"]={**(s.get("memory_preparation") or {}),"source_sha256":s["source_sha256"],
                "status":"combined_candidate_prepared","heap_recovery_verified":True,
                "observed_reclaimed_bytes":comparison["minimum_observed_delta_bytes"],"heap_sha256":comparison["patched_sha256"],
                "note":"Matched original-mode physical comparison passed; combined 720p candidate still untested."}
        s["phase"]="test";s["message"]="";A.save(folder,s)
        if media or (s.get("incremental_output") is True and s["hardware"].get("environment")=="original_xbox"):
            A.prepare_media(folder,s,media,out,meta,packer,progress,stopped)
        return s,res
