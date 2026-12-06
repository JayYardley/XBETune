"""Discover root-pool backing capacity and construct bounded original-mode trials.

The recognizer follows a configured byte count into a callback allocation,
then the same count and returned backing pointer into a linked pool factory.
A matching runtime root extent and allocator-owned high-water accounting
are mandatory before a reduction is proposed. No title-specific addresses.
"""
import re,struct
from dataclasses import replace
from .patch import Recipe
from . import tagged_pool as T

CATEGORY="original-mode tagged pool capacity"
PREFIX="research-prehd-pool-"
MIB=1024*1024
PAGE=4096
START=re.compile(rb"\xa1(.{4})\x89\x04\x24\xa1(.{4})\x85\xc0",re.S)
ALLOC=bytes.fromhex("8b4c240451ffd083c40485c089442408")
FINAL=re.compile(rb"\x8b\x5c\x24\x0c\x8b\x4c\x24\x10\x56\x33\xc0\xe8(.{4})\x83\xc4\x04\xbe.{4}\xa3(.{4})",re.S)
CALLBACK=re.compile(rb"\x8b\x44\x24\x04\x50\x6a\x00\xe8(.{4})\xc3",re.S)
FORWARD=re.compile(rb"\x8b\x44\x24\x04\xff\x74\x24\x08\xc1\xe8\x03\x83\xe0\x08\x50\xff\x35.{4}\xe8.{4}\xc2\x08\x00",re.S)
FACTORY=re.compile(rb"\xf7\xc5\x00\x00\x00\x02\x57\x8b\xc5\x53\x74\x0b\x56\xe8(.{4})\x83\xc4\x0c\xeb\x0a\x8b\xce\xe8(.{4})\x83\xc4\x08\x8b\xf0",re.S)

def u(n):return struct.pack("<I",n)
def n(raw):return struct.unpack("<I",raw)[0]
def rel(va,raw):return va+5+struct.unpack("<i",raw)[0]
def decoded(res,va,size,mn):
    return any(a==va and sz==size and m==mn for a,sz,m,_ in res.disasm_function(va))
def writable(x,va):
    sec=x.section_of_va(va)
    return bool(sec and sec.writable and sec.flags&2 and va%4==0 and va+4<=sec.vaddr+sec.vsize)

def discover(x,res):
    if not hasattr(x,"sections") or not hasattr(res,"disasm_function"):return []
    key=x.sha256() if hasattr(x,"sha256") else None
    cached=getattr(res,"_root_pool_recovery_cache",None)
    if key is not None and cached and cached[0]==key:return cached[1]
    pools=T.discover(x,res)
    if not pools:return []
    sections=[];total=0
    for sec in x.sections:
        if not sec.executable or not sec.flags&2:continue
        size=min(sec.raw_size,sec.vsize);total+=size
        if total>32*MIB:return []
        raw=x.read_va(sec.vaddr,size)
        if raw:sections.append((sec,raw))
    out=[]
    for pool in pools:
        head=pool["head_va"];ctors=set(pool["constructors"])
        for f in getattr(res,"funcs",{}).values():
            if not 32<=f.size<=4096:continue
            raw=x.read_va(f.va,f.size)
            if not raw:continue
            for start in START.finditer(raw):
                cap_raw,cb_raw=start.groups();cap,cb=n(cap_raw),n(cb_raw)
                if not writable(x,cap) or not writable(x,cb):continue
                # The callback gets the original saved count; its result is
                # written into the neighbouring local used by the factory.
                at=raw.find(ALLOC,start.end(),min(len(raw),start.end()+128))
                if at<0:continue
                final=FINAL.search(raw,at+len(ALLOC),min(len(raw),at+len(ALLOC)+192))
                if not final or n(final.group(2))!=head:continue
                factory_call=f.va+final.start()+11
                factory=rel(factory_call,final.group(1))
                if not decoded(res,f.va+start.start(),5,"mov") or not decoded(res,f.va+at+5,2,"call") or not decoded(res,factory_call,5,"call"):continue
                ff=getattr(res,"funcs",{}).get(factory)
                if not ff or not 32<=ff.size<=4096:continue
                fac=FACTORY.search(x.read_va(factory,ff.size) or b"")
                if not fac:continue
                direct={rel(factory+fac.start()+13,fac.group(1)),rel(factory+fac.start()+25,fac.group(2))}
                if not direct<=ctors or len(direct)!=2:continue
                # Every executable literal capacity reference is either a
                # known initializer store or this one allocator consumer.
                stores=[];callbacks=[];bad=False
                for sec,data in sections:
                    for match in re.finditer(re.escape(cap_raw),data):
                        i=match.start();va=sec.vaddr+i
                        if va==f.va+start.start()+1:continue
                        if i<2 or data[i-2:i]!=b"\xc7\x05" or i+8>len(data):
                            bad=True;break
                        old=n(data[i+4:i+8]);site=va-2
                        if not 4*MIB<=old<=64*MIB or old%PAGE or not decoded(res,site,10,"mov") or any(site+j in res.branch_destinations or site+j in res.xrefs for j in range(1,10)):
                            bad=True;break
                        stores.append((site,old))
                    if bad:break
                    for match in re.finditer(rb"\xc7\x05"+re.escape(cb_raw)+rb"(.{4})",data,re.S):
                        site=sec.vaddr+match.start()
                        if decoded(res,site,10,"mov"):callbacks.append(n(match.group(1)))
                if bad or not 1<=len(stores)<=8 or len(set(callbacks))!=1:continue
                callback=callbacks[0]
                cm=CALLBACK.fullmatch(x.read_va(callback,13) or b"")
                if not cm or not decoded(res,callback+7,5,"call"):continue
                forwarded=rel(callback+7,cm.group(1))
                fm=FORWARD.match(x.read_va(forwarded,29) or b"")
                if not fm or not decoded(res,forwarded,4,"mov"):continue
                # Only a capacity with a unique writer can be mapped back
                # from the observed extent. Leave other mode defaults intact.
                for site,old in stores:
                    if sum(v==old for _,v in stores)!=1:continue
                    out.append({"head_va":head,"capacity_global_va":cap,"capacity_bytes":old,
                                "writer_va":site,"initializer_va":f.va,"factory_va":factory,
                                "callback_va":callback,"forwarder_va":forwarded})
    unique={ (v["head_va"],v["writer_va"]):v for v in out }
    result=list(unique.values())[:8]
    if key is not None:res._root_pool_recovery_cache=(key,result)
    return result

def summary(x,res):
    return {"structures":discover(x,res),"physical_recovery_verified":False}

def observed_roots(x,s):
    state=s.get("native_continuation") or {};result=[]
    for trial in state.get("emulator_trials",[]):
        v=trial.get("result") or {}
        if trial.get("verified_observation") is not True or v.get("kind")!="unified_observation":continue
        if v.get("original_game_sha256")!=x.sha256() or v.get("environment")!="xemu" or v.get("ram_profile_mib")!=s.get("hardware",{}).get("ram_mb"):continue
        if v.get("disc_readback_verified") is not True or v.get("live_hook_and_payload_verified") is not True or v.get("emulator_exit_code") is not None:continue
        if (v.get("coverage") or {}).get("guest_reset"):continue
        duration=v.get("run_seconds");last=v.get("last_sample_seconds")
        if isinstance(duration,(int,float)) and isinstance(last,(int,float)) and duration-last>20:continue
        for row in v.get("tagged_pool_observations",[]):
            if row.get("root_sample_count",0)>=3 and row.get("root_sample_span_seconds",0)>=60 and row.get("root_sample_age_seconds",999)<=20 and not row.get("root_sample_invalid"):
                result.append((row,False))
    v=state.get("physical_unified_result") or {}
    if v.get("running_disk_identity_verified") is True and v.get("live_hook_and_payload_verified") is True and not v.get("fault_flags") and (v.get("source_sha256")==x.sha256() or v.get("original_game_sha256")==x.sha256()):
        result.extend((row,True) for row in v.get("tagged_pool_observations",[]))
    return result

def trial_capacities(cap,peak,free,physical_single=False):
    if any(type(v)!=int for v in (cap,peak,free)) or not 0<peak<cap or not 0<free<=cap or cap%PAGE:return ()
    # Internal slack is not physical free RAM. Keep generous peak headroom
    # and use the original-mode runtime trial to check this hypothesis.
    margin=max(4*MIB,(peak+3)//4)
    limit=min(cap//8,4*MIB,cap-peak-margin,free//2)
    if physical_single:limit=min(limit,MIB,cap-peak-max(4*MIB,peak//2))
    cut=limit//PAGE*PAGE
    return tuple(dict.fromkeys(cap-d//PAGE*PAGE for d in (cut,cut//2,cut//4) if d//PAGE*PAGE>=256*1024))

def expanded_limit(cap,peak,free):
    """Absolute measured ceiling, not permission for a first trial."""
    if any(type(v)!=int for v in (cap,peak,free)) or not 0<peak<cap or not 0<free<=cap or cap%PAGE:return 0
    return max(0,min(cap//4,8*MIB,cap-peak-max(4*MIB,(peak+3)//4),free//2)//PAGE*PAGE)

def measured_ladder(cap,peak,free,working=0,physical_single=False):
    initial=trial_capacities(cap,peak,free,physical_single)
    if not initial or physical_single:return initial
    limit=expanded_limit(cap,peak,free)
    if type(working)!=int or working<0 or working>limit or working%PAGE:return initial
    # Advance beyond the conservative initial limit only after an exact
    # smaller original-mode experiment passed. Never jump more than 2 MiB.
    if working<cap-max(initial):return initial
    cuts={cap-v for v in initial}
    cuts.add(working)
    step=min(limit,working+2*MIB)//PAGE*PAGE
    if step-working>=256*1024:
        cuts.add(step)
        # A midpoint lets the scheduler recover below a failed upper step.
        mid=(working+(step-working)//2)//PAGE*PAGE
        if mid-working>=256*1024:cuts.add(mid)
    return tuple(cap-cut for cut in sorted(cuts,reverse=True) if 0<cut<=limit)

def recipe(x,row,new):
    va=row["writer_va"];old=row["capacity_bytes"]
    before=b"\xc7\x05"+u(row["capacity_global_va"])+u(old)
    if x.read_va(va,10)!=before:return None
    key=f"tagged-pool-capacity-{va:x}-{new:x}"
    return Recipe(key,"Reduce linked root pool backing allocation",va,before,before[:6]+u(new),
                  category=CATEGORY,group=key,confidence="probable",rationale="Same configured byte count feeds backing allocator and pool construction.")

def candidates(x,res,s):
    from .test_lab import Experiment
    samples=observed_roots(x,s);out=[]
    if not samples:return out
    for d in discover(x,res):
        cap=d["capacity_bytes"];matches=[]
        for row,physical in samples:
            root=row.get("root_pool") or {}
            if row.get("head_va")!=d["head_va"] or root.get("configured_extent_bytes")!=cap:continue
            peak=root.get("peak_accounted_bytes");free=root.get("internal_free_bytes")
            used=root.get("current_accounted_bytes")
            if any(type(v)!=int for v in (peak,free,used)) or not 0<=used<=peak<=cap or not 0<=free<=cap:continue
            if not 0<=cap-used-free<=256*1024:continue
            p=row.get("root_max_peak_bytes",peak);q=row.get("root_min_free_bytes",free)
            if type(p)!=int or type(q)!=int or not peak<=p<=cap or not 0<=q<=free:continue
            matches.append((p,q,physical))
        if not matches:continue
        peak=max(v[0] for v in matches);free=min(v[1] for v in matches)
        physical_single=all(v[2] for v in matches)
        # Only a structurally reconstructed plan hash from this exact local
        # session authorizes a larger step. No title-specific working sizes.
        from .reports import plan_hash
        working=0;retained=set()
        from .memory_trial_policy import effective_trials,retained_working
        for t in retained_working(effective_trials(s.get("memory_preparation") or {},s.get("history",[]),s.get("qualification_results",[]))):
            cut=t.get("capacity_cut_bytes")
            if t.get("outcome")!="works" or type(cut)!=int or cut%PAGE or not 256*1024<=cut<=expanded_limit(cap,peak,free):continue
            old=recipe(x,d,cap-cut)
            if old and plan_hash((old,))==t.get("plan_sha256"):
                working=max(working,cut);retained.add(cap-cut)
        ladder=set(measured_ladder(cap,peak,free,working,physical_single))
        # A previously working exact plan remains reconstructable as long
        # as current measured limits still support it.
        ladder.update(retained)
        for new in sorted(ladder):
            r=recipe(x,d,new)
            if not r:continue
            out.append(Experiment("original-mode-memory-optimization",f"Measured root pool trial: {(cap-new)//1024} KiB smaller",
                "Reduce the discovered backing allocation and matching pool extent at unchanged resolution.","ready",
                (f"Observed allocator-accounted peak {peak} bytes of {cap}; proposed capacity {new}.",),
                ("Experimental; heap counters may reset and sampled gameplay is incomplete. Physical RAM savings are not established.",),
                (r,),"probable",("tagged_pool_capacity",),(640,480)))
    return out

def split(x,res,experiment):
    rows=tuple(r for r in experiment.recipes if r.category==CATEGORY or (r.group or "").startswith("tagged-pool-capacity-"))
    prefixed=experiment.key.startswith(PREFIX)
    if not rows:
        if prefixed:raise ValueError("Combined root pool group absent")
        return experiment
    if len(rows)!=1:raise ValueError("Expected one independently tested root pool capacity")
    r=rows[0];valid=False
    for d in discover(x,res):
        cap=d["capacity_bytes"]
        if len(r.new)!=10:continue
        new=n(r.new[-4:]);cut=cap-new
        if not 256*1024<=cut<=min(cap//4,8*MIB) or new%PAGE:continue
        want=recipe(x,d,new)
        if want and (r.id,r.va,r.expected,r.new,r.category,r.group,r.depends_on,r.conflicts_with)==(want.id,want.va,want.expected,want.new,want.category,want.group,want.depends_on,want.conflicts_with):
            valid=True;break
    if not valid:raise ValueError("Root pool edit failed independent reconstruction")
    other=tuple(v for v in experiment.recipes if v is not r)
    if not other:
        if prefixed or experiment.key!="original-mode-memory-optimization":raise ValueError("Invalid standalone root pool trial")
        return experiment
    if not prefixed or any(r.id in v.depends_on for v in other):raise ValueError("Combined pool trial must retain independent HD parent")
    return replace(experiment,key=experiment.key[len(PREFIX):],recipes=other)

def compose(x,res,s,hd):
    from .reports import plan_hash
    from .test_lab import preflight
    from .memory_trial_policy import effective_trials,retained_working
    good={v.get("plan_sha256") for v in retained_working(effective_trials(s.get("memory_preparation") or {},s.get("history",[]),s.get("qualification_results",[])))}
    if not good:return []
    out=[]
    # Keep alternative tested capacities available for later failures;
    # interleave them across HD parents so the largest cut cannot fill the
    # entire bounded queue before a less aggressive cut is considered.
    best={}
    for mem in candidates(x,res,s):
        if plan_hash(mem.recipes) not in good:continue
        r=mem.recipes[0];cut=n(r.expected[-4:])-n(r.new[-4:])
        best.setdefault(r.va,[]).append((cut,mem))
    choices=[v for rows in best.values() for v in sorted(rows,key=lambda v:-v[0])[:3]]
    ordered=sorted(hd,key=lambda v:(not v.key.startswith(("research-prehd-pushbuffer-","research-runtime-heap-")),not v.key.startswith(("research-native-mode-","research-ltcg-display-"))))
    for base in ordered:
        for _,mem in sorted(choices,key=lambda v:-v[0]):
            if not base.ready or base.target!=(1280,720):continue
            if any(a.va<b.va+len(b.new) and b.va<a.va+len(a.new) for a in mem.recipes for b in base.recipes):continue
            exp=replace(base,key=PREFIX+base.key,title=base.title+" + tested root pool reduction",
                        recipes=tuple(base.recipes)+mem.recipes,touched=tuple(base.touched)+mem.touched,
                        evidence=tuple(base.evidence)+("Original-mode root pool trial reported working; physical savings not verified.",))
            if not preflight(x,res,exp)[0]:out.append(exp)
            if len(out)>=8:return out
    return out
