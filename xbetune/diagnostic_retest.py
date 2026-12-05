"""Separate diagnostic retest of a failed, reproducible generated plan.

No new kernel imports or automatic heap changes. Pressure instrumentation
may call an existing MmQueryStatistics import after a null return, subject
to explicit expert review of call context. Retests remain separate from
parent outcomes and use bounded, independently reconstructed edits.
"""
import json,re,uuid,shutil
from pathlib import Path
from . import auto_pipeline as A,reports as R,allocation_probe,allocation_pressure,adaptive_graphics as G,stage_probe
from .analysis import Analyzer
from .patch import Recipe,PatchError
from .runtime_graphics import checked_session
from .xbe import Xbe

FAILURES=("black_screen","freeze","crash","slow","fmv","distorted","hud","no_improvement")
MAX_EDITS=128

def eligible(s):
    history=s.get("history",[])
    last=history[-1] if history else {}
    return (s.get("phase") in ("blocked","exhausted") and s.get("hardware_confirmed") is True
            and s.get("hardware",{}).get("environment")=="original_xbox"
            and A.confirmed_baseline(s)
            and str(last.get("key","")).startswith("plan:") and last.get("stage") not in ("allocation-order-720p","allocation-order-recovery-720p") and last.get("outcome") in FAILURES
            and len(s.get("reports",[]))<20)

def bounded_json(path):
    path=Path(path)
    if path.stat().st_size>512*1024:raise PatchError("Diagnostic input exceeds supported size")
    obj=json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj,dict):raise PatchError("Invalid diagnostic input")
    return obj

def recover_parent(original,parent,journal,plan):
    if journal.get("xbetune_journal")!=1 or journal.get("source_sha256")!=original.sha256() or journal.get("patched_sha256")!=parent.sha256():
        raise PatchError("Failed patch journal identity mismatch")
    rows=journal.get("applied")
    if not isinstance(rows,list) or not 1<=len(rows)<=MAX_EDITS+32:raise PatchError("Unsupported parent journal length")
    recipes=[];spans=[]
    for row in rows:
        if not isinstance(row,dict):raise PatchError("Invalid journal entry")
        if row.get("category")=="section integrity":continue
        va=row.get("va");before=row.get("original");after=row.get("new")
        if type(va)!=int or not all(isinstance(v,str) and re.fullmatch(r"[0-9a-fA-F]{2,128}",v) and len(v)%2==0 for v in (before,after)):
            raise PatchError("Only small fixed-length journal edits are supported")
        old,new=bytes.fromhex(before),bytes.fromhex(after)
        sec=original.section_of_va(va)
        if len(old)!=len(new) or not sec or not sec.flags&2 or va+len(old)>sec.vaddr+min(sec.vsize,sec.raw_size) or original.read_va(va,len(old))!=old or parent.read_va(va,len(new))!=new:
            raise PatchError("Parent edit is not a reproducible preloaded section change")
        if any(va<b+len(raw) and b<va+len(new) for b,raw in spans):raise PatchError("Overlapping parent edits")
        recipes.append(Recipe(str(row.get("id")),"Reproduce failed parent",va,old,new))
        spans.append((va,new))
    if not 1<=len(recipes)<=MAX_EDITS or R.plan_hash(recipes)!=plan or checked_session(original,recipes).xbe.sha256()!=parent.sha256():
        raise PatchError("Could not reproduce exact failed parent")
    if not any(original.read_va(va,len(raw))!=raw for va,raw in spans):raise PatchError("No changed parent instructions")
    return spans

def select_probe(original,parent,res,spans,prefer_graphics=False,*,existing=None,prefer_visibility=False,stopped=lambda:False,progress=lambda text:None):
    from . import graphics_retest as GFX
    modes=(*GFX.MODES,"return","counter","allocation","allocation_pressure","allocation_order_trace") if prefer_graphics else ("allocation_order_trace","allocation_pressure","allocation","return","counter",*GFX.MODES)
    if prefer_visibility:modes=("frame_timing","visibility_query")+tuple(m for m in modes if m not in ("frame_timing","visibility_query"))
    if existing is not None:
        mode=existing.get("mode")
        if mode not in modes:raise PatchError("Unsupported saved diagnostic mode")
        modes=(mode,)
    for mode in modes:
        if stopped():raise ValueError("Diagnostic investigation cancelled")
        progress("Checking diagnostic placement: "+mode)
        if mode in GFX.MODES:
            try:return GFX.select(original,parent,res,spans,mode,existing)
            except (PatchError,ValueError,AttributeError,KeyError,TypeError):continue
        if mode=="allocation_order_trace":
            from . import allocation_order_probe as O
            if existing is None:
                options=O.suggestions(res,track_release=True,track_pressure=True)+O.suggestions(res,track_release=True)+O.suggestions(res,track_release=False,track_pressure=True)+O.suggestions(res,track_release=False)
            else:options=O.suggestions(res,track_release="release" in existing,track_pressure="stats_slot" in existing)
            for call,cave,storage,recipes,info,occupied in options:
                if stopped():raise ValueError("Diagnostic investigation cancelled")
                if existing is not None and any(existing.get(k)!=v for k,v in {"call":call,"cave":cave,"storage":storage,**info}.items()):continue
                try:
                    if any(not parent.section_of_va(va) or not parent.section_of_va(va).flags&2 or original.read_va(va,n)!=parent.read_va(va,n) or any(va<b+len(raw) and b<va+n for b,raw in spans) for va,n in occupied):continue
                    trial=checked_session(parent,recipes)
                    if any(trial.xbe.read_va(va,len(raw))!=raw for va,raw in spans):continue
                    return mode,mode,"Two selected contiguous allocation sites",(call,cave,storage,info),trial
                except (PatchError,ValueError):continue
            continue
        if mode=="allocation_pressure":suggestions=allocation_pressure.suggestions(res);make=allocation_pressure.recipes
        elif mode=="allocation":suggestions=allocation_probe.suggestions(res);make=allocation_probe.recipes
        else:
            suggestions=G.suggest_stage_probes(res,return_status=mode=="return")
            make=stage_probe.return_recipes if mode=="return" else G.counter_recipes
        for stage,name,call,cave,storage in suggestions:
            if stopped():raise ValueError("Diagnostic investigation cancelled")
            if existing is not None and (call,cave,storage)!=tuple(existing.get(k) for k in ("call","cave","storage")):continue
            try:
                recipes=make(parent,res,call,cave,storage)
                trial=checked_session(parent,recipes)
                size={"return":12,"counter":4,"allocation":16,"allocation_pressure":allocation_pressure.SAMPLE_BYTES}[mode]
                occupied=[(r.va,len(r.new)) for r in recipes]+[(storage,size)]
                if mode=="allocation_pressure":
                    stats=allocation_pressure.stats_slot(parent)
                    _,slot,_=allocation_probe.import_at(parent,res,call)
                    occupied.extend(((stats,4),(slot,4)))
                for va,n in occupied:
                    sec=parent.section_of_va(va)
                    if not sec or not sec.flags&2 or original.read_va(va,n)!=parent.read_va(va,n) or any(va<b+len(raw) and b<va+n for b,raw in spans):raise PatchError("Diagnostic overlaps parent modifications")
                if any(trial.xbe.read_va(va,len(raw))!=raw for va,raw in spans):continue
                return mode,stage,name,(call,cave,storage),trial
            except (PatchError,ValueError):continue
    raise PatchError("No supported non-overlapping diagnostic placement")

class Retest:
    def __init__(self,folder,s,packer="",converter="",*,progress=lambda text:None,stopped=lambda:False):
        if not eligible(s):raise PatchError("No eligible failed generated test")
        self.folder=Path(folder);self.s=s;self.packer=packer;self.converter=converter
        h=s["history"][-1];directory=h.get("directory","")
        if Path(directory).name!=directory or not directory.startswith("test-"):raise PatchError("Invalid failed test directory")
        p=self.folder/directory/"default.xbe";self.parent=Xbe.load(str(p))
        m=bounded_json(str(p)+".xbetune-lab.json");j=bounded_json(str(p)+".xbetune-patch.json")
        if m.get("schema")!="xbetune-lab-v1" or m.get("source_sha256")!=s["source_sha256"] or m.get("patched_sha256")!=h["sha256"] or self.parent.sha256()!=h["sha256"] or m.get("plan_sha256")!=h["key"][5:]:
            raise PatchError("Failed test identity changed")
        self.parent_manifest=m;self.parent_history=dict(h)
        self.root=self.folder/("diagnostic-"+self.parent.sha256()[:16])
        self.out=self.root/"default.xbe";self.desc=Path(str(self.out)+".xbetune-probe.json")
        existing=None
        if self.root.exists():
            existing,_,_=stage_probe.validate_descriptor(self.desc)
            if existing.get("source_sha256")!=self.parent.sha256():raise PatchError("Saved diagnostic parent changed")
        with A.source_game(s["source"],packer,converter) as (x,_):
            A.checked_source(s,x);self.spans=recover_parent(x,self.parent,j,h["key"][5:])
            if stopped():raise ValueError("Diagnostic investigation cancelled")
            res=Analyzer(self.parent,learn=False,cancel=stopped,progress=lambda stage,fraction:progress(f"Failed-patch analysis: {stage} ({int(fraction*100)}%)")).run()
            prefer=s.get("last_diagnosis",{}).get("code") in ("audio_without_picture","graphics_call_error","graphics_call_returned","rendering_symptom","paired_surface_error","surface_generation_invalidated") or h.get("outcome") in ("distorted","hud","no_improvement")
            self.mode,self.stage,self.name,self.addresses,self.trial=select_probe(x,self.parent,res,self.spans,prefer,existing=existing,prefer_visibility=h.get("outcome")=="slow",stopped=stopped,progress=progress)
        if existing is not None and existing.get("patched_sha256")!=self.trial.xbe.sha256():raise PatchError("Saved diagnostic could not be reproduced")
        self.d=stage_probe.descriptor(self.parent,self.trial.xbe,self.out,*self.addresses[:3],self.mode,pair_info=self.addresses[3] if len(self.addresses)==4 else None)
        self.meta={"schema":"xbetune-lab-v1","stage":"diagnostic-retest","source_sha256":s["source_sha256"],
                   "patched_sha256":self.trial.xbe.sha256(),"target_resolution":m.get("target_resolution",[]),
                   "patch_ids":[],"quality":"UNVERIFIED","diagnostic_parent_sha256":self.parent.sha256(),"diagnostic_mode":self.mode}
    def prepare(self,*,reviewed=False):
        if reviewed is not True:raise PatchError("Expert review of unused storage and call ABI required")
        if not self.root.exists():
            self.root.mkdir()
            try:
                with self.out.open("xb") as f:f.write(self.trial.xbe.data)
                for p,obj in ((self.desc,self.d),(Path(str(self.out)+".xbetune-patch.json"),self.trial.journal()),(Path(str(self.out)+".xbetune-lab.json"),self.meta)):
                    with p.open("x",encoding="utf-8") as f:json.dump(obj,f,indent=2)
                stage_probe.validate_descriptor(self.desc)
            except Exception:
                shutil.rmtree(self.root);raise
        self.verify_local()
        self.media_note=""
        with A.source_game(self.s["source"],self.packer,self.converter) as (x,media):
            A.checked_source(self.s,x)
            game=self.root/"game"
            if media is not None:
                confirmed=A.confirmed_baseline(self.s)
                if not game.exists():
                    dependency=A.prepare_game_copy(media,self.out,game,self.meta,baseline_confirmed=confirmed)
                else:
                    from .media_dependencies import require,require_copy
                    if game.is_symlink() or A.digest(game/"default.xbe")!=self.meta["patched_sha256"]:
                        raise PatchError("Prepared diagnostic game changed")
                    dependency=require_copy(game,media) if confirmed else require(game)
                self.media_note=A.dependency_note(len((dependency or {}).get("preexisting_unresolved_paths",[])))
                return game
            if game.exists():raise PatchError("Cannot verify cached diagnostic game without original media")
        return self.out
    def deploy(self,host,username,password,drive,allow_unknown_space=False,*,approved=False,progress=lambda t:None,stopped=lambda:False):
        from .xbox_deploy import deploy
        self.verify_local()
        game=self.root/"game"
        if not game.is_dir():raise PatchError("Prepare a complete diagnostic game before transfer")
        return deploy(game,host,username,password,drive,self.d["patched_sha256"],approved=approved,
                      allow_unknown_space=allow_unknown_space,progress=progress,stopped=stopped)

    def verify_local(self):
        if A.digest(self.out)!=self.d["patched_sha256"] or bounded_json(self.desc)!=self.d or bounded_json(str(self.out)+".xbetune-lab.json")!=self.meta:
            raise PatchError("Diagnostic output or descriptor changed")
        return stage_probe.validate_descriptor(self.desc)
    def add_sample(self,report,sample):
        if not isinstance(sample,dict) or sample.get("source_sha256")!=self.parent.sha256() or sample.get("mode")!=self.mode:return False
        local={**report,"source_sha256":self.parent.sha256()}
        if not R.add_probe_sample(local,sample):return False
        report["stage_probe"]=local["stage_probe"]
        return True

    def capture(self,monitor):
        self.verify_local()
        def verify():
            regions=monitor.readable_regions()
            for va,raw in self.spans:
                if monitor.read_probe_bytes(va,len(raw),regions)!=raw:raise PatchError("Running title does not match failed parent edits")
        verify()
        first=stage_probe.capture(self.desc,monitor)
        second=stage_probe.capture(self.desc,monitor)
        verify()
        if {k:v for k,v in first.items() if k!="utc"}!={k:v for k,v in second.items() if k!="utc"}:raise PatchError("Counters changed during capture; retry at a stable checkpoint")
        report=R.manifest_report(self.meta,{"outcome":"unknown","baseline":"yes","environment":"original_xbox"},self.s["hardware"])
        if second.get("mode")!=self.mode or not self.add_sample(report,second):raise PatchError("Invalid diagnostic observations")
        return second
    def report(self,report_dir,outcome,sample):
        if outcome not in (*FAILURES,"works"):raise PatchError("Select observed diagnostic outcome")
        self.verify_local()
        r=R.manifest_report(self.meta,{"outcome":outcome,"baseline":"yes","environment":"original_xbox"},self.s["hardware"],{"title_id":self.s["title_id"]})
        if sample is not None and (not isinstance(sample,dict) or sample.get("mode")!=self.mode or not self.add_sample(r,sample)):raise PatchError("Invalid diagnostic sample")
        r["diagnostic_parent_sha256"]=self.parent.sha256()
        r["diagnostic_mode"]=self.mode
        r["diagnostic_parent_plan_sha256"]=self.parent_history["key"][5:]
        r["diagnostic_parent_report_id"]=self.parent_history["report_id"]
        # One separately identified retest per parent. Never replace the
        # parent report or include this as a normal candidate result.
        namespace=":reservation:" if self.mode=="reservation_outcome" else ":diagnostic:"
        r["report_id"]=R.sha256((self.s["id"]+namespace+self.parent.sha256()).encode()).hexdigest()[:32]
        path=Path(report_dir)/(r["report_id"]+".json")
        if path.exists():
            old=bounded_json(path)
            if not R.valid(old) or any(old.get(k)!=r.get(k) for k in ("source_sha256","patched_sha256","diagnostic_parent_sha256","diagnostic_parent_plan_sha256","diagnostic_parent_report_id","diagnostic_mode","hardware","outcome","stage_probe")):
                raise PatchError("A different diagnostic result already exists for this parent")
            r=old
        else:R.store(report_dir,r)
        return r
