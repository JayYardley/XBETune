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
    h=s.get("hardware",{});history=s.get("history",[])
    return (s.get("phase") in ("exhausted","blocked") and s.get("hardware_confirmed") is True and
            h.get("environment")=="original_xbox" and h.get("ram_mb") in (64,128) and h.get("cable")=="component" and
            any(v.get("key")=="baseline" and v.get("outcome")=="works" for v in history) and
            any(v.get("key")!="baseline" and v.get("outcome") in ("black_screen","freeze","crash","slow","fmv") for v in history))

class Workspace:
    def __init__(self,folder,s,packer="",converter=""):
        if not eligible(s):raise ValueError("Requires a failed automatic HD test with a working original and confirmed compatible hardware")
        self.root=Path(folder).resolve()/"memory-recovery"
        self.ram=s["hardware"]["ram_mb"]
        self.root.mkdir(exist_ok=True)
        p=self.root/"source.xbe"
        with A.source_game(s["source"],packer,converter) as (x,_):
            A.checked_source(s,x)
            if not p.exists():
                with p.open("xb") as f:f.write(x.data)
        self.x=Xbe.load(str(p));A.checked_source(s,self.x)
        self.res=Analyzer(self.x,symbols=False).run()
        self.descriptor=self.root/"arena.xbe.xbetune-probe.json"
        self.measurements=self.root/"arena-checkpoints.json"
        self.manifest=self.root/"reduced.xbe.xbetune-lab.json"
        self.pair=self.root/"pair"/"pair.json"
        self.combined=self.root/"combined-720p.xbe"
    def prepare_arena(self,*,reviewed=False):
        if reviewed is not True:raise ValueError("Expert verification of unused storage and single-owner arena required")
        if arena_capacity.scan(self.x,self.res)[1]:raise ValueError("Arena discovery incomplete; cannot begin a reduction experiment")
        choices=arena_multi.suggestions(self.res)
        if not choices:raise ValueError("No supported multi-writer arena with available diagnostic storage")
        _,_,call,cave,storage=choices[0]
        addresses=(call,cave,storage)
        _,_,_,info=arena_multi.layout(self.x,self.res,*addresses)
        session=checked_session(self.x,arena_multi.recipes(self.x,self.res,*addresses))
        output=self.root/"arena.xbe"
        d=stage_probe.descriptor(self.x,session.xbe,output,*addresses,"arena_multi",pair_info=info)
        made=[]
        try:
            with output.open("xb") as f:made.append(output);f.write(session.xbe.data)
            for p,data in ((self.descriptor,d),(self.root/"arena.xbe.xbetune-patch.json",session.journal())):
                with p.open("x",encoding="utf-8") as f:made.append(p);json.dump(data,f,indent=2)
        except Exception:
            for p in reversed(made):p.unlink(missing_ok=True)
            raise
        return H.source_identity(self.x,self.res,self.descriptor)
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
            self.measurements.rename(self.root/("interrupted-"+uuid.uuid4().hex+".json"))
    def plan(self,**settings):
        return H.plan(H.source_identity(self.x,self.res,self.descriptor),self.samples(),attested=True,ram_mib=self.ram,**settings)
    def reduce(self,*,reviewed=False,**settings):
        return arena_resize.export(self.x,self.res,self.descriptor,self.samples(),self.root/"reduced.xbe",reviewed=reviewed,attested=True,ram_mib=self.ram,**settings)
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
