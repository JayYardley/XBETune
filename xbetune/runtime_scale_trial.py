"""Reviewed in-game A/B/A scale actuator, not a production adaptive controller.

Reuse an original wait -> default presentation -> unit-scale call sequence.
Only replace the two stack arguments of the existing scale call. No extra
GPU calls, allocation, memory mailbox or unverified GPU-busy-time inference.
"""
import json,struct
from pathlib import Path
from . import frame_timing_probe as T
from .runtime_graphics import Code,u32,_rel32,checked_session
from .engine_experiments import storage_check
from .patch import PatchError,Recipe
from .scale_contract import unit_site,FACTORS
from .scale_paths import SCALE
from .native_mode_candidate import _fields,_related
from .internal_resolution import pair,overlaps
from .xbe import Xbe

MODE="runtime_scale_trial"
UNIT=0x3f800000
WARMUP=4
SAMPLES=32
WINDOW=WARMUP+SAMPLES
PHASE,SEEN,POSITION,FAULT,REQUESTS=range(T.SIZE,T.SIZE+20,4)
BASE=T.SIZE+20
SIZE=BASE+3*20
HOLD_LIMIT=120
DECISION,HOLD_REQUESTS,HOLD_RESTORED=range(SIZE,SIZE+12,4)
RESPONSE_SIZE=SIZE+12
CYCLES,TOTAL_HOLD,COOLDOWN,HOLD_BAD,EARLY_EXITS,STOP_REASON=range(RESPONSE_SIZE,RESPONSE_SIZE+24,4)
REPEAT_SIZE=RESPONSE_SIZE+24
MAX_CYCLES=3
COOLDOWN_LIMIT=120
BAD_LIMIT=3

def state_size(response=False,repeat=False):
    if type(response)!=bool or type(repeat)!=bool or (repeat and not response):raise PatchError("Invalid scale response mode")
    return REPEAT_SIZE if repeat else RESPONSE_SIZE if response else SIZE
KEYS=("timing_present","timing_wait","timing_boundaries","trial_scale","trial_factor","trial_present_args")

def check(p,w,b,s,factor,args):
    T.check_rows(p,w,b)
    if type(factor)!=float or factor not in FACTORS:raise PatchError("Unsupported runtime trial factor")
    if not isinstance(s,list) or len(s)!=2 or any(type(n)!=int or not 0x10000<=n<0x80000000 for n in s):
        raise PatchError("Invalid scale site")
    argc=T.NAMES[p[2]][1]
    if not isinstance(args,str) or len(args)>40:raise PatchError("Invalid presentation arguments")
    try:raw=bytes.fromhex(args)
    except ValueError as exc:raise PatchError("Invalid presentation arguments") from exc
    i=0
    for _ in range(argc):
        if raw[i:i+2]==b"\x6a\x00":i+=2
        elif raw[i:i+5]==b"\x68\x00\x00\x00\x00":i+=5
        else:raise PatchError("Require original default presentation arguments")
    if i!=len(raw) or w[0]+5+len(raw)!=p[0] or p[0]+15!=s[0]:
        raise PatchError("Require contiguous wait/presentation/scale sequence")
    if len({r[0] for r in (p,w,*b)})+1!=len({r[0] for r in (p,w,*b,s)}):raise PatchError("Duplicate scale hook")
    return raw

def identity(x,res,factor):
    if res.xbe.sha256()!=x.sha256():raise PatchError("Analysis identity differs")
    fs=res.findings
    ds=[v for v in fs if v.category=="resolution_setup" and v.data.get("linked")]
    vs=[v for v in fs if v.category=="viewport_setup" and v.data.get("linked")]
    if len(ds)!=1 or len(vs)!=1:raise PatchError("Require one recognized display and viewport")
    d,v=ds[0],vs[0]
    if d.data.get("linked")!="Direct3D_CreateDevice" or v.data.get("linked")!="D3DDevice_SetViewport" or any(
        (q.data.get("width"),q.data.get("height"))!=(1280,720) or q.data.get("branch_group") is not None or q.data.get("guard") or q.data.get("video_aware") for q in (d,v)
    ) or v.data.get("origin")!=[0,0] or _fields(x,d) is None:
        raise PatchError("Require checked progressive non-MSAA 720p setup")
    if not _related(res,d.func_va,v.func_va):raise PatchError("Display and viewport relationship unresolved")
    if any(q.category in ("render_target","screen_framing","mode_dependent_resolution") for q in fs):
        raise PatchError("Unresolved separate render-target or screen-space path")
    from .graphics_contracts import inventory
    h=inventory(res)
    if h["truncated"] or h["counts"]["scaling"]!=1 or any(h["counts"][k] for k in (
        "recorded_commands","fast_shader_constants","shader_mode","copy","copy_state","fast_target","target_binding","tile","display_persistence")):
        raise PatchError("Unresolved graphics-state or resource dependencies")
    from .nv2a_dependencies import summary
    inline=summary(res)
    if inline["truncated"] or any(inline["counts"][k] for k in ("runtime_aa","surface_format","surface_pitch","surface_offsets")):
        raise PatchError("Unresolved inline graphics layout")
    p,w,b=T.identity(x,res);s=unit_site(x,res);call,target=s["call_va"],s["target_va"]
    if p[0] not in {a for a,t in res.funcs[s["function_va"]].calls}:raise PatchError("Scale and presentation not in same caller")
    if not 0<=p[0]-w[0]-5<=20:raise PatchError("Wait not adjacent to presentation")
    raw=x.read_va(w[0]+5,p[0]-w[0]-5)
    if raw is None:raise PatchError("Missing original presentation arguments")
    info=(p,w,b,[call,target],factor,raw.hex());check(*info)
    joins=set(res.xrefs)|set(res.branch_destinations)
    if any(w[0]<a<call+5 for a in joins):raise PatchError("Alternate entry into trial sequence")
    if x.read_va(p[0]+5,10)!=(b"\x68"+u32(UNIT))*2:raise PatchError("Original scale literals differ")
    spans=pair(x,d);vp=pair(x,v)
    if not spans or not vp or overlaps(spans,vp) or overlaps([(w[0],call+5)],spans+vp):raise PatchError("Display or viewport sites not independent")
    return info

def actuator(cave,target,state,factor,*,response=False,repeat=False):
    """At the selected scale CALL, change only its duplicated arguments."""
    if type(factor)!=float or factor not in FACTORS or state%4:raise PatchError("Invalid scale trial")
    state_size(response,repeat)
    bits=struct.unpack("<I",struct.pack("<f",factor))[0]
    c=Code(cave)
    def a(off):return u32(state+off)
    def cmp(off,n):c.emit(b"\x81\x3d"+a(off)+u32(n))
    def put(off,n):c.emit(b"\xc7\x05"+a(off)+u32(n))
    def inc(off):c.emit(b"\xff\x05"+a(off))
    def load(off):c.emit(b"\xa1"+a(off))
    def store(off):c.emit(b"\xa3"+a(off))
    def j(op,k):c.jump(bytes.fromhex(op),k)
    def go(k):j("e9",k)
    c.emit(b"\x9c\x60\xb8\x01\x00\x00\x00\xf0\x0f\xc1\x05"+a(T.ACTIVE)+b"\x85\xc0")
    j("0f85","abort")
    # Original arguments at +40/+44 after PUSHFD/PUSHAD.
    for off in (40,44):
        c.emit(b"\x81\x7c\x24"+bytes([off])+u32(UNIT));j("0f85","abort")
    cmp(T.FAULT,0);j("0f85","abort")
    cmp(FAULT,0);j("0f85","original")
    cmp(T.BOUND,1);j("0f85","abort")
    cmp(PHASE,3);j("0f84","hold_entry" if response else "original")
    # Each original scale call must follow one new presentation entry.
    load(SEEN);c.emit(b"\x40\x3b\x05"+a(T.ENTRIES));j("0f85","abort");store(SEEN)
    cmp(T.REJECTED,0);j("0f85","abort")
    cmp(SEEN,1);j("0f84","choose")
    load(SEEN);c.emit(b"\x48\x3b\x05"+a(T.MATCHED));j("0f85","abort")
    cmp(T.FRAME,0);j("0f84","abort");cmp(T.WAIT,0);j("0f84","abort")
    inc(POSITION);cmp(POSITION,WARMUP);j("0f86","choose")
    for phase in range(3):
        cmp(PHASE,phase);j("0f84",f"phase{phase}")
    go("abort")
    for phase in range(3):
        off=BASE+phase*20
        c.label(f"phase{phase}");inc(off)
        # 64-bit bounded accumulators, at most 32 unsigned DWORD samples.
        for source,dest in ((T.FRAME,off+4),(T.WAIT,off+12)):
            load(source);c.emit(b"\x01\x05"+a(dest)+b"\x83\x15"+a(dest+4)+b"\x00")
        cmp(POSITION,WINDOW);j("0f82","choose");j("0f85","abort")
        put(POSITION,0);inc(PHASE);go("choose")
    c.label("choose")
    if response:
        cmp(PHASE,3);j("0f84","assess")
    cmp(PHASE,1);j("0f85","original")
    inc(REQUESTS);c.emit(b"\x61\x9d\x68"+u32(bits)+b"\x68"+u32(bits));go("call")
    if response:
        # Divide bounded 64-bit sums by 32; resulting means fit a DWORD.
        def average(phase,offset):
            base=BASE+phase*20+offset
            load(base);c.emit(b"\x8b\x15"+a(base+4)+b"\x0f\xac\xd0\x05")
        def threshold():
            c.emit(b"\x89\xc1\xc1\xe9\x03\x29\xc8")
        c.label("assess")
        if repeat:
            cmp(CYCLES,MAX_CYCLES);j("0f83","abort");inc(CYCLES)
        # Stable native baselines plus strict improvement in both interval
        # and original wait means, not inferred GPU utilization.
        for offset in (4,12):
            for first,second in ((0,2),(2,0)):
                average(second,offset);c.emit(b"\x89\xc3")
                average(first,offset);threshold();c.emit(b"\x39\xc3");j("0f82","no_benefit")
            average(1,offset);c.emit(b"\x89\xc3")
            for native in (0,2):
                average(native,offset)
                c.emit(b"\x39\xc3");j("0f83","no_benefit")
                threshold();c.emit(b"\x39\xc3");j("0f87","no_benefit")
        put(DECISION,2);go("hold_request")
        c.label("no_benefit");put(DECISION,1);go("original")
        c.label("hold_entry")
        if not repeat:
            cmp(DECISION,2);j("0f85","original")
            cmp(HOLD_RESTORED,1);j("0f84","original")
        load(SEEN);c.emit(b"\x40\x3b\x05"+a(T.ENTRIES));j("0f85","abort");store(SEEN)
        cmp(T.REJECTED,0);j("0f85","abort")
        load(SEEN);c.emit(b"\x48\x3b\x05"+a(T.MATCHED));j("0f85","abort")
        cmp(T.FRAME,0);j("0f84","abort");cmp(T.WAIT,0);j("0f84","abort")
        if repeat:
            cmp(DECISION,1);j("0f84","cooldown")
            cmp(DECISION,2);j("0f85","abort")
            cmp(HOLD_RESTORED,1);j("0f84","cooldown")
        cmp(HOLD_REQUESTS,HOLD_LIMIT);j("0f84","hold_restore");j("0f87","abort")
        if repeat:
            # Exclude warmup; withdraw after three successive matched
            # intervals more than 12.5% worse than the reduced trial mean.
            cmp(HOLD_REQUESTS,WARMUP);j("0f86","hold_request")
            for source,offset in ((T.FRAME,4),(T.WAIT,12)):
                average(1,offset)
                c.emit(b"\x8b\x1d"+a(source)+b"\x39\xc3");j("0f86","healthy_"+str(offset))
                # Subtract before comparing to avoid overflow in threshold.
                c.emit(b"\x29\xc3\xc1\xe8\x03\x39\xc3");j("0f87","bad_hold")
                c.label("healthy_"+str(offset))
            put(HOLD_BAD,0);go("hold_request")
            c.label("bad_hold");inc(HOLD_BAD);cmp(HOLD_BAD,BAD_LIMIT);j("0f82","hold_request");j("0f85","abort")
            inc(EARLY_EXITS);put(STOP_REASON,2);put(HOLD_RESTORED,1);go("original")
        c.label("hold_request");inc(HOLD_REQUESTS)
        if repeat:inc(TOTAL_HOLD)
        c.emit(b"\x61\x9d\x68"+u32(bits)+b"\x68"+u32(bits));go("call")
        c.label("hold_restore");put(HOLD_RESTORED,1)
        if repeat:put(STOP_REASON,1)
        go("original")
        if repeat:
            c.label("cooldown")
            cmp(CYCLES,MAX_CYCLES);j("0f84","original");j("0f87","abort")
            inc(COOLDOWN);cmp(COOLDOWN,COOLDOWN_LIMIT);j("0f82","original");j("0f85","abort")
            # Restart a fresh A/B/A trial only after a native-only cooldown.
            # Global timing counters, observed sequence and sticky faults
            # remain intact. The interval after this call starts phase zero.
            for k in (PHASE,POSITION,REQUESTS,DECISION,HOLD_REQUESTS,HOLD_RESTORED,COOLDOWN,HOLD_BAD,STOP_REASON,*range(BASE,SIZE,4)):
                put(k,0)
            go("original")
    c.label("abort");c.emit(b"\xf0\x83\x0d"+a(FAULT)+b"\x01")
    c.label("original");c.emit(b"\x61\x9d"+b"\xff\x74\x24\x08"*2)
    c.label("call");c.emit(b"\xe8"+_rel32(cave+len(c.data),target))
    c.emit(b"\x9c\xf0\xff\x0d"+a(T.ACTIVE)+b"\x9d\xc2\x08\x00")
    return c.finish()

def payloads(cave,state,p,w,b,s,factor,args,*,response=False,repeat=False):
    check(p,w,b,s,factor,args)
    code,hooks=T.payloads(cave,state,p,w,b)
    va=cave+len(code);code+=actuator(va,s[1],state,factor,response=response,repeat=repeat)
    return code,hooks+[(s[0],b"\xe8"+_rel32(s[0],va))]

def spans(x,cave,state,info,code,*,response=False,repeat=False):
    p,w,b,s,factor,args=info;raw=check(*info)
    seq=(w[0],s[0]+5-w[0],True)
    all_spans=[(cave,len(code),True),(state,state_size(response,repeat),False),seq]+[(a,5,True) for a,_,_ in b]
    all_spans.extend((t,16,True) for t in sorted({p[1],w[1],s[1],*[r[1] for r in b]}))
    for i,(a,n,exe) in enumerate(all_spans):
        if not T.mapped(x,a,n,exe) or any(a<q+m and q<a+n for q,m,_ in all_spans[:i]):
            raise PatchError("Trial spans not independent mapped storage")
        if not exe and any(a<t+4 and t<a+n for t in x.kernel_imports):raise PatchError("Trial state intersects imports")
    if state%4 or x.read_va(w[0]+5,len(raw))!=raw or x.read_va(p[0]+5,10)!=(b"\x68"+u32(UNIT))*2:
        raise PatchError("Trial argument sequence differs")

def recipes(x,res,cave,state,info,*,response=False,repeat=False):
    if info!=identity(x,res,info[4]):raise PatchError("Trial identity differs")
    code,hooks=payloads(cave,state,*info,response=response,repeat=repeat);spans(x,cave,state,info,code,response=response,repeat=repeat)
    pad=storage_check(x,res,cave,len(code),exec=True)
    if storage_check(x,res,state,state_size(response,repeat),write=True)!=bytes(state_size(response,repeat)):raise PatchError("Trial state must be zero")
    parts=[("code",cave,pad,code)]+[(str(i),a,x.read_va(a,5),h) for i,(a,h) in enumerate(hooks)]
    return [Recipe(MODE+"-"+name,"Reviewed runtime scale trial "+name,a,old,new,category=MODE,group=MODE,
                   depends_on=[MODE+"-"+k for k,*_ in parts if k!=name]) for name,a,old,new in parts]

def validate(x,d):
    info=tuple(d[k] for k in KEYS);c,s=d["cave"],d["storage"]
    response=descriptor_response(d);repeat=descriptor_repeat(d)
    code,hooks=payloads(c,s,*info,response=response,repeat=repeat);spans(x,c,s,info,code,response=response,repeat=repeat)
    if d["call"]!=info[0][0] or x.read_va(c,len(code))!=code or x.read_va(s,state_size(response,repeat))!=bytes(state_size(response,repeat)) or any(x.read_va(a,5)!=h for a,h in hooks):
        raise PatchError("Runtime scale trial payload differs")
    return hooks[0][1],code,hooks

def descriptor_response(d):
    if "trial_response" in d and d["trial_response"] is not True:raise PatchError("Invalid response descriptor")
    return d.get("trial_response") is True

def descriptor_repeat(d):
    if "trial_repeat" in d and (d["trial_repeat"] is not True or not descriptor_response(d)):raise PatchError("Invalid repeated-response descriptor")
    return d.get("trial_repeat") is True

def response_decision(phases):
    """Exact host counterpart of the guest integer mean comparisons."""
    if len(phases)!=3 or any(p["samples"]!=SAMPLES for p in phases):return None
    for key in ("presentation_ticks","original_wait_ticks"):
        a,b,c=(p[key]//SAMPLES for p in phases)
        if c<a-a//8 or a<c-c//8 or b>=a or b>=c or b>a-a//8 or b>c-c//8:return False
    return True

def summarize(raw,*,response=False,repeat=False):
    if len(raw)!=state_size(response,repeat):raise PatchError("Incomplete runtime scale trial")
    timing=T.summarize(raw[:T.SIZE])
    phase,seen,pos,fault,requests=struct.unpack_from("<5I",raw,T.SIZE)
    if phase>3 or pos>=WINDOW or fault>1 or requests>WINDOW or seen>timing["presentation_entries"] or (phase==3 and pos):
        raise PatchError("Inconsistent trial phase")
    phases=[]
    for i in range(3):
        count,frame,wait=struct.unpack_from("<IQQ",raw,BASE+i*20)
        expected=SAMPLES if i<phase else max(0,pos-WARMUP) if i==phase else 0
        if count!=expected or (not count and (frame or wait)) or (count and not count<=wait<=frame<=count*0xffffffff):
            raise PatchError("Inconsistent trial totals")
        phases.append({"samples":count,"presentation_ticks":frame,"original_wait_ticks":wait})
    invalid=bool(fault or timing["fault_flags"])
    if not invalid and requests!=(0 if phase==0 else pos+1 if phase==1 else WINDOW):
        raise PatchError("Inconsistent scale requests")
    extra={}
    if repeat:
        cycles,total,cooldown,bad,early,reason=struct.unpack_from("<6I",raw,RESPONSE_SIZE)
        if (cycles>MAX_CYCLES or total>cycles*HOLD_LIMIT or cooldown>=COOLDOWN_LIMIT or bad>BAD_LIMIT or early>cycles or reason not in (0,1,2)
            or (phase<3 and (cooldown or bad or reason or cycles>=MAX_CYCLES))
            or (phase==3 and not cycles and not invalid)):
            raise PatchError("Inconsistent repeated response state")
        extra={"repeat_mode":True,"completed_comparison_cycles":cycles,"max_comparison_cycles":MAX_CYCLES,
               "total_additional_reduced_requests":total,"native_cooldown_calls":cooldown,"early_native_returns":early,
               "last_hold_end_reason":("none","limit","timing_regression")[reason]}
    if response:
        decision,hold,restored=struct.unpack_from("<3I",raw,SIZE)
        if decision not in (0,1,2) or hold>HOLD_LIMIT or restored not in (0,1) or (decision!=2 and (hold or restored)) or (restored and hold!=HOLD_LIMIT and not (repeat and reason==2 and WARMUP<hold<HOLD_LIMIT)):
            raise PatchError("Inconsistent response hold state")
        if repeat and ((phase<3 and (hold or decision or restored)) or bool(reason)!=bool(restored) or (reason==2 and (bad!=BAD_LIMIT or not early)) or (reason==1 and hold!=HOLD_LIMIT) or (cooldown and not (decision==1 or restored)) or total<hold):
            raise PatchError("Inconsistent response hold state")
        if phase!=3 and decision:raise PatchError("Premature response decision")
        if phase==3 and not invalid and (decision!=(2 if response_decision(phases) else 1) or (decision==2 and not hold)):
            raise PatchError("Response decision differs from measured totals")
        extra.update({"response_mode":True,"response_decision":("pending","no_benefit","bounded_reduced_hold")[decision],
               "hold_requests":hold,"hold_limit":HOLD_LIMIT,"original_request_after_hold":bool(restored and not invalid)})
        if repeat:extra["all_comparison_cycles_finished"]=bool(cycles==MAX_CYCLES and phase==3 and (decision==1 or restored) and not invalid)
    return {**extra,"mode":MODE,"phase":phase,"position":pos,"observed_scale_boundaries":seen,"reduced_factor_requests":requests,
            "trial_fault":bool(fault),"timing":timing,"phases":phases,
            "trial_sequence_complete":phase==3 and not invalid,"effective_raster_verified":False,"gpu_busy_time_verified":False}

def capture(read,state,*,response=False,repeat=False):
    n=state_size(response,repeat);raw=read(state,n)
    if raw!=read(state,n):raise PatchError("Trial changed during capture")
    return summarize(raw,response=response,repeat=repeat)

def export(x,res,factor,out,*,reviewed=False,response=False,repeat=False):
    if reviewed is not True:raise PatchError("Review working 720p and isolated fixed-factor test results first")
    from .engine_discovery import PlacementIndex
    from .xploder_adapter import shared_plan
    from .stage_probe import descriptor
    out=Path(out).resolve()
    if x.path:
        src=Path(x.path).resolve()
        if src.parent==out.parent or src.parent in out.parents:raise PatchError("Choose output outside original game")
        if src.read_bytes()!=bytes(x.data):raise PatchError("Source changed after scan")
    info=identity(x,res,factor);p,w,b,s,_,_=info
    size=state_size(response,repeat);n=len(payloads(p[0],p[0]&~3,*info,response=response,repeat=repeat)[0])
    shared_plan([("scale-trial-code","code",n),("scale-trial-state","data",size)])
    idx=PlacementIndex(res);recs=None
    avoid=[(w[0],s[0]+5)]+[(a,a+5) for a,_,_ in b]+[(t,t+16) for t in {p[1],w[1],s[1],*[r[1] for r in b]}]
    for cave in idx.find(n,executable=True,exclude=avoid,limit=12):
        for state in idx.find(size,writable=True,exclude=avoid+[(cave,cave+n)],limit=12):
            try:recs=recipes(x,res,cave,state,info,response=response,repeat=repeat)
            except (PatchError,ValueError):continue
            break
        if recs:break
    if not recs:raise PatchError("No verified unused storage for isolated trial")
    trial=checked_session(x,recs)
    d=descriptor(x,trial.xbe,out.name,p[0],cave,state,MODE,pair_info={**dict(zip(KEYS,info)),**({"trial_response":True} if response else {}),**({"trial_repeat":True} if repeat else {})})
    made=[]
    try:
        for path,data in ((out,bytes(trial.xbe.data)),(Path(str(out)+".xbetune-patch.json"),json.dumps(trial.journal(),indent=2).encode()),
                          (Path(str(out)+".xbetune-probe.json"),json.dumps(d,indent=2).encode())):
            with path.open("xb") as stream:made.append(path);stream.write(data)
        if Xbe.load(str(out)).sha256()!=d["patched_sha256"]:raise PatchError("Trial readback differs")
    except Exception:
        for path in made:path.unlink()
        raise
    return {"source_sha256":d["source_sha256"],"patched_sha256":d["patched_sha256"],"factor":factor,
            "state_bytes":size,"code_bytes":n,"response_mode":response,"repeat_mode":repeat,"max_comparison_cycles":MAX_CYCLES if repeat else 1,"max_additional_reduced_requests":HOLD_LIMIT*(MAX_CYCLES if repeat else 1) if response else 0,"warmup_intervals_per_phase":WARMUP,"measured_intervals_per_phase":SAMPLES,
            "experimental":True,"live_adaptive_verified":False,"descriptor":str(out)+".xbetune-probe.json"}


def assessment(v):
    """Readable comparison for a locally verified capture; raw ticks only."""
    if not isinstance(v,dict) or v.get("mode")!=MODE or v.get("trial_sequence_complete") is not True:return {"status":"incomplete_or_invalid"}
    phases=v.get("phases")
    if not isinstance(phases,list) or len(phases)!=3 or any(not isinstance(p,dict) or p.get("samples")!=SAMPLES or
        any(type(p.get(k))!=int or not SAMPLES<=p[k]<=SAMPLES*0xffffffff for k in ("presentation_ticks","original_wait_ticks"))
        or p["original_wait_ticks"]>p["presentation_ticks"] for p in phases):return {"status":"incomplete_or_invalid"}
    if v.get("trial_fault") is not False or T.clean(v.get("timing")) is None or v["timing"]["fault_flags"]:return {"status":"incomplete_or_invalid"}
    a,b,c=phases
    def comparison(key):return [round((1-b[key]/q[key])*100,2) for q in (a,c)]
    return {"status":"consistent_measured_benefit" if response_decision(phases) else "benefit_not_established",
            "presentation_interval_reduction_percent_vs_native_before_after":comparison("presentation_ticks"),
            "original_wait_reduction_percent_vs_native_before_after":comparison("original_wait_ticks"),
            "mean_presentation_ticks":[round(p["presentation_ticks"]/SAMPLES,2) for p in phases],
            "same_scene_and_clock_required":True,"effective_raster_verified":False,"gpu_busy_time_verified":False,
            "live_adaptive_verified":False}
