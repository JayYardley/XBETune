"""Matched, isolated presentation-interval experiment and call-rate sampling.

Counts a single selected call, not completed frames. No changes to timing
constants, delay loops, memory allocations, or resolution.
"""
from pathlib import Path
import json,math,struct,time,shutil
from datetime import datetime,timezone
from statistics import median
from . import adaptive_graphics as G,stage_probe
from .patch import Recipe,PatchError
from .runtime_graphics import checked_session
from .research_patch import _checked_immediate
from .engine_experiments import storage_check

def interval_recipe(x,res):
    found={}
    for f in res.findings:
        if f.category!="resolution_setup":continue
        for site in f.data.get("sites",()):
            if site.get("role")!="FullScreen_PresentationInterval":continue
            if not _checked_immediate(x,site):raise PatchError("Unverified presentation interval encoding")
            va=site["imm_va"]
            if not f.data.get("linked") or site["imm"]!=2 or (f.data.get("fields") or {}).get("FullScreen_PresentationInterval")!=2:
                raise PatchError("Requires one uniquely linked interval of two refreshes")
            sec=x.section_of_va(va)
            if not sec or not sec.executable or not sec.flags&2 or va+4>sec.vaddr+min(sec.vsize,sec.raw_size):
                raise PatchError("Interval must be a preloaded executable immediate")
            found[va]=site
    if len(found)!=1:raise PatchError("No unique linked two-refresh presentation interval")
    va=next(iter(found))
    return Recipe("frame-interval-two-to-one","Use one refresh rather than two",va,struct.pack("<I",2),struct.pack("<I",1),category="frame pacing")

def presentation_site(x,res,interval):
    calls=set()
    for f in res.funcs.values():
        for call,target in f.calls:
            callee=res.funcs.get(target);name=(callee.name or "").lower().replace("_","") if callee else ""
            if "d3d" in name and any(v in name for v in ("present","swap")):calls.add(call)
    if len(calls)!=1:raise PatchError("Requires one recognized presentation call site; call rate is not proof of FPS")
    for stage,name,call,cave,data in G.suggest_stage_probes(res,limit=256):
        if stage!="frame presentation" or call not in calls:continue
        try:
            recipes=G.counter_recipes(x,res,call,cave,data)
            spans=[(r.va,len(r.new)) for r in recipes]+[(data,4)]
            if any(va<interval.va+4 and interval.va<va+n for va,n in spans):continue
            if any(not x.section_of_va(va).flags&2 for va,n in spans):continue
            storage_check(x,res,cave,14,exec=True);storage_check(x,res,data,4,write=True)
            return (call,cave,data),recipes
        except (PatchError,ValueError):continue
    raise PatchError("No supported preloaded presentation-counter placement")

class Pair:
    def __init__(self,x,res,*,dual=False):
        if res.xbe.sha256()!=x.sha256():raise PatchError("Source and analysis differ")
        self.x=x;self.interval=interval_recipe(x,res)
        self.addresses,probe=presentation_site(x,res,self.interval)
        self.simulation=None;self.simulation_name=None
        if dual:
            from .frame_topology import second_counter
            self.simulation,extra,self.simulation_name=second_counter(x,res,self.addresses,self.interval)
            probe=[*probe,*extra]
        self.normal=checked_session(x,[self.interval])
        self.baseline=checked_session(x,probe)
        self.modified=checked_session(x,[self.interval,*probe])
        locations=[self.addresses]+([self.simulation] if self.simulation else [])
        for va,n in [(va,n) for addresses in locations for va,n in zip(addresses,(5,14,4))]:
            if self.baseline.xbe.read_va(va,n)!=self.modified.xbe.read_va(va,n):raise PatchError("Counter placement differs between roles")
        self.root=None;self.descriptors={};self.sim_descriptors={}
    def prepare(self,folder,*,approved=False):
        if approved is not True:raise PatchError("Explicit experimental review required")
        folder=Path(folder).resolve()
        if self.x.path:
            source=Path(self.x.path).resolve()
            if source.parent==folder or source.parent in folder.parents:raise PatchError("Select output outside original game folder")
            if source.is_file() and source.read_bytes()!=bytes(self.x.data):raise PatchError("Original executable changed")
        folder.mkdir()
        try:
            for name,session in (("interval-one",self.normal),("baseline-counter",self.baseline),("interval-one-counter",self.modified)):
                out=folder/(name+".xbe")
                with out.open("xb") as f:f.write(session.xbe.data)
                with Path(str(out)+".xbetune-patch.json").open("x",encoding="utf-8") as f:json.dump(session.journal(),f,indent=2)
                if name.endswith("-counter"):
                    d=stage_probe.descriptor(self.x,session.xbe,out,*self.addresses,"counter")
                    path=Path(str(out)+".xbetune-probe.json")
                    with path.open("x",encoding="utf-8") as f:json.dump(d,f,indent=2)
                    stage_probe.validate_descriptor(path);self.descriptors[name]=(path,d)
                    if self.simulation:
                        sd=stage_probe.descriptor(self.x,session.xbe,out,*self.simulation,"counter")
                        sp=Path(str(out)+".simulation-probe.json")
                        with sp.open("x",encoding="utf-8") as f:json.dump(sd,f,indent=2)
                        stage_probe.validate_descriptor(sp);self.sim_descriptors[name]=(sp,sd)
            self.root=folder
        except Exception:
            shutil.rmtree(folder);self.descriptors={};self.sim_descriptors={};raise
        return folder
    def measure(self,role,monitor,*,clock=time.monotonic,pause=time.sleep,stopped=lambda:False,consistency=False):
        from . import pacing_consistency as PC
        window_count=PC.WINDOW_COUNT if consistency else 3
        delay=PC.INTERVAL_SECONDS if consistency else 3.0
        min_gap=PC.MIN_GAP if consistency else 2.0
        max_gap=PC.MAX_GAP if consistency else 10.0
        max_read=PC.MAX_READ_SECONDS if consistency else .25
        if role not in self.descriptors:raise PatchError("Prepare matched builds first")
        path,expected=self.descriptors[role]
        d,hook,stub=stage_probe.validate_descriptor(path)
        if d!=expected:raise PatchError("Counter descriptor changed")
        raw=self.interval.expected if role=="baseline-counter" else self.interval.new
        checks=[(d["call"],hook),(d["cave"],stub),(self.interval.va,raw)]
        counters=[("presentation",d["storage"])]
        if self.simulation:
            sp,expected_sim=self.sim_descriptors[role]
            sd,sh,ss=stage_probe.validate_descriptor(sp)
            if sd!=expected_sim or sd["patched_sha256"]!=d["patched_sha256"]:raise PatchError("Simulation descriptor changed")
            checks.extend(((sd["call"],sh),(sd["cave"],ss)))
            counters.append(("simulation",sd["storage"]))
        def verify():
            regions=monitor.readable_regions()
            for va,data in checks:
                if monitor.read_probe_bytes(va,len(data),regions)!=data:raise PatchError("Running build does not match selected experiment")
            return regions
        def sample():
            regions=verify()
            result={}
            for name,va in counters:
                t0=clock();n=struct.unpack("<I",monitor.read_probe_bytes(va,4,regions))[0];t1=clock()
                if not 0<=t1-t0<=max_read:raise PatchError("Debugger read latency too high for this measurement")
                result[name]=(t0,t1,n)
            if max(v[1] for v in result.values())-min(v[0] for v in result.values())>(.2 if consistency else .5):raise PatchError("Counter sampling skew too high")
            verify()
            return result
        windows=[];simulation_windows=[];prior=sample()
        for _ in range(window_count):
            if stopped():raise PatchError("Measurement cancelled")
            pause(delay)
            if stopped():raise PatchError("Measurement cancelled")
            now=sample();windows.append(rate_window(prior["presentation"],now["presentation"],min_gap=min_gap,max_gap=max_gap))
            if self.simulation:simulation_windows.append(rate_window(prior["simulation"],now["simulation"],min_gap=min_gap,max_gap=max_gap))
            prior=now
        result={"schema":"xbetune-pacing-consistency-v1" if consistency else "xbetune-presentation-rate-v1","source_sha256":self.x.sha256(),"patched_sha256":d["patched_sha256"],
                "role":role,"utc":datetime.now(timezone.utc).isoformat(),"windows":windows,
                "median_calls_per_second":median(w["calls_per_second"] for w in windows),
                "simulation_windows":simulation_windows,
                "interpretation":"Selected presentation call entry rate, not displayed FPS or game speed."}
        if consistency:
            result["consistency"]=PC.summarize(windows)
            if simulation_windows:result["simulation_consistency"]=PC.summarize(simulation_windows)
        return result

def rate_window(a,b,*,min_gap=2.0,max_gap=10.0):
    t0,t1,n=a;t2,t3,m=b
    if not all(math.isfinite(v) for v in (t0,t1,t2,t3)) or not t0<=t1<t2<=t3 or t2-t1<min_gap or t3-t0>max_gap:
        raise PatchError("Invalid measurement interval")
    if not all(type(v)==int and 0<=v<=0xffffffff for v in (n,m)) or m<n:raise PatchError("Counter reset or wrapped; repeat uninterrupted")
    delta=m-n
    return {"calls":delta,"elapsed_seconds":(t2+t3-t0-t1)/2,"calls_per_second":delta/((t2+t3-t0-t1)/2),
            "lower_calls_per_second":delta/(t3-t0),"upper_calls_per_second":delta/(t2-t1)}

def compare(pair,baseline,modified,*,same_scene=False,game_speed="unknown",audio="unknown",physics="unknown"):
    if same_scene is not True:raise PatchError("Confirm the same console, mode, scene and uninterrupted measurement conditions")
    for role,s in (("baseline-counter",baseline),("interval-one-counter",modified)):
        if not isinstance(s,dict) or s.get("schema")!="xbetune-presentation-rate-v1" or s.get("role")!=role or s.get("source_sha256")!=pair.x.sha256() or s.get("patched_sha256")!=pair.descriptors[role][1]["patched_sha256"]:
            raise PatchError("Measurement identity mismatch")
        w=s.get("windows")
        if not isinstance(w,list) or len(w)!=3 or any(not isinstance(v,dict) or not all(type(v.get(k)) in (float,int) and math.isfinite(v[k]) and v[k]>=0 for k in ("calls_per_second","lower_calls_per_second","upper_calls_per_second")) or not v["lower_calls_per_second"]<=v["calls_per_second"]<=v["upper_calls_per_second"] for v in w):
            raise PatchError("Invalid measurement windows")
    if any(v not in ("same","changed","unknown") for v in (game_speed,audio,physics)):raise PatchError("Invalid gameplay observation")
    sim_status="not_measured"
    if getattr(pair,"simulation",None):
        sim_status=simulation_comparison(baseline.get("simulation_windows"),modified.get("simulation_windows"))
    lo=min(w["lower_calls_per_second"] for w in modified["windows"])
    hi=max(w["upper_calls_per_second"] for w in baseline["windows"])
    status="regression_reported" if "changed" in (game_speed,audio,physics) else "simulation_rate_changed" if sim_status=="changed" else "review_uninstrumented_test" if lo>hi and sim_status in ("not_measured","within_tolerance") and all(v=="same" for v in (game_speed,audio,physics)) else "inconclusive"
    return {"schema":"xbetune-pacing-comparison-v1","source_sha256":pair.x.sha256(),"uninstrumented_sha256":pair.normal.xbe.sha256(),
            "baseline":baseline,"modified":modified,"game_speed":game_speed,"audio":audio,"physics":physics,"status":status,"simulation_rate":sim_status,
            "interpretation":"Operator-attested comparison of selected call rates. Not proof of displayed FPS or unchanged simulation."}


def simulation_comparison(a,b):
    """5% tolerance is an experimental call-rate screen, not gameplay proof.
    Require all window bounds to fit the tolerance before allowing review.
    """
    def bounds(w):
        if not isinstance(w,list) or len(w)!=3:raise PatchError("Missing simulation measurement windows")
        for v in w:
            if not isinstance(v,dict) or not all(type(v.get(k)) in (int,float) and math.isfinite(v[k]) and v[k]>=0 for k in ("lower_calls_per_second","calls_per_second","upper_calls_per_second")) or not v["lower_calls_per_second"]<=v["calls_per_second"]<=v["upper_calls_per_second"]:
                raise PatchError("Invalid simulation window")
        return min(v["lower_calls_per_second"] for v in w),max(v["upper_calls_per_second"] for v in w)
    alo,ahi=bounds(a);blo,bhi=bounds(b)
    if alo<=0 or blo<=0:return "inconclusive"
    if blo>ahi*1.05 or bhi<alo*.95:return "changed"
    if blo>=ahi*.95 and bhi<=alo*1.05:return "within_tolerance"
    return "inconclusive"


def compare_consistency(pair,baseline,modified,*,same_scene=False):
    from . import pacing_consistency as PC
    if same_scene is not True:raise PatchError("Confirm matching scene, console and video mode")
    for role,s in (("baseline-counter",baseline),("interval-one-counter",modified)):
        if not isinstance(s,dict) or s.get("schema")!="xbetune-pacing-consistency-v1" or s.get("role")!=role or s.get("source_sha256")!=pair.x.sha256() or s.get("patched_sha256")!=pair.descriptors[role][1]["patched_sha256"]:
            raise PatchError("Consistency measurement identity mismatch")
    result=PC.compare(baseline["windows"],modified["windows"])
    if getattr(pair,"simulation",None):
        result["simulation"]=PC.compare(baseline.get("simulation_windows"),modified.get("simulation_windows"))
    return {"schema":"xbetune-pacing-consistency-comparison-v1","source_sha256":pair.x.sha256(),
            "baseline_sha256":baseline["patched_sha256"],"modified_sha256":modified["patched_sha256"],**result}
