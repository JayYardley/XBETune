"""Passive original presentation and synchronization-wait timing.

TSC cycles approximate CPU elapsed time, not GPU execution time, scanout or
completed frames. Never insert new GPU commands, waits or query IDs.
"""
import struct
from .runtime_graphics import Code,u32,_rel32
from .engine_experiments import direct_target,stack_abi,storage_check
from .patch import Recipe,PatchError
from .guarded_surface_ledger import boundaries,checked_rows
from .frame_lifecycle import inventory,NAMES
from .visibility_query_probe import mapped
from .symbols import SIGS

MODE="frame_timing"
WAIT_APIS=("D3D_KickOffAndWaitForIdle","D3DDevice_BlockUntilIdle")
ACTIVE,FAULT,BOUND,ENTRIES,WAITS,VALID,LAST_LO,LAST_HI,START_LO,START_HI,WINDOW_WAITS,WINDOW_WAIT,MATCHED,REJECTED,FRAME,WAIT=range(0,64,4)
SIZE=64
FAULT_MASK=15

def check_rows(present,wait,rows):
    checked_rows(rows)
    for row in (present,wait):
        if not isinstance(row,list) or len(row)!=3 or any(type(v)!=int or not 0x10000<=v<0x80000000 for v in row[:2]):
            raise PatchError("Invalid timing call identity")
    if present[2] not in NAMES or NAMES[present[2]][0]!="present" or wait[2] not in WAIT_APIS:
        raise PatchError("Unsupported original synchronization ABI")
    calls=[present[0],wait[0],*[r[0] for r in rows]]
    if len(set(calls))!=len(calls):raise PatchError("Duplicate timing calls")

def identity(x,res):
    inv=inventory(x,res)
    if inv["truncated"]:raise PatchError("Incomplete frame inventory")
    presents=[r for r in inv["calls"] if r["role"]=="present"]
    if len(presents)!=1:raise PatchError("Require unique recognized presentation call")
    p=presents[0]
    possible={va:s for va,s in res.symbols.items() if s.base.startswith((*WAIT_APIS,"D3DDevice_Present","D3DDevice_Swap"))}
    if p["interior_reference"]:raise PatchError("Referenced presentation interior")
    present=[p["call_va"],p["target_va"],p["api"]]
    waits=[];present_seen=[];total=0
    for fn,f in res.funcs.items():
        for call,t in f.calls:
            total+=1
            if total>131072:raise PatchError("Timing inventory truncated")
            if t not in possible:continue
            s=possible[t]
            if s.base.startswith(("D3DDevice_Present","D3DDevice_Swap")):
                present_seen.append((call,t));continue
            if s.base not in WAIT_APIS or s.ltcg or not s.sig or s.sig.get("conv")!="stdcall" or s.sig.get("params")!=[] or SIGS.get(s.base,{}).get("params")!=[]:
                raise PatchError("Unresolved synchronization ABI")
            if fn!=p["function_va"] or not fn<=call<=fn+f.size-5:
                raise PatchError("Wait not directly associated with selected presentation")
            waits.append([call,t,s.base])
    if present_seen!=[tuple(present[:2])] or len(waits)!=1:raise PatchError("Ambiguous presentation or original wait")
    wait=waits[0];rows=boundaries(x,res)
    check_rows(present,wait,rows)
    for call,t,api in (present,wait,*rows):
        if not mapped(x,call,5,True) or not mapped(x,t,16,True) or direct_target(x,res,call)[1]!=t:
            raise PatchError("Timing call or target differs")
        if any(call<i<call+5 for i in set(res.xrefs)|set(res.branch_destinations)):raise PatchError("Referenced timing instruction interior")
        stack_abi(res,t,4*(NAMES[api][1] if api in NAMES else 0))
    return present,wait,rows

def blob(cave,target,state,api):
    if state%4 or api not in NAMES and api not in WAIT_APIS:raise PatchError("Invalid timing observer")
    role,argc=NAMES[api] if api in NAMES else ("wait",0)
    c=Code(cave)
    def a(off):return u32(state+off)
    def cmp(off,n):c.emit(b"\x81\x3d"+a(off)+u32(n))
    def put(off,n):c.emit(b"\xc7\x05"+a(off)+u32(n))
    def inc(off):c.emit(b"\xff\x05"+a(off))
    def load(off):c.emit(b"\xa1"+a(off))
    def store(off):c.emit(b"\xa3"+a(off))
    def fault(n):c.emit(b"\xf0\x83\x0d"+a(FAULT)+bytes([n]))
    def j(op,k):c.jump(bytes.fromhex(op),k)
    def jump(k):j("e9",k)
    # Atomic entry count covers the original call; concurrent or recursive
    # observed calls permanently invalidate timing rather than blocking.
    c.emit(b"\x9c\x60\xb8\x01\x00\x00\x00\xf0\x0f\xc1\x05"+a(ACTIVE)+b"\x85\xc0")
    j("0f84","single");fault(1);jump("invoke")
    c.label("single")
    if role in ("initialize","reset","release"):
        cmp(BOUND,0xffffffff);j("0f84","saturated");inc(BOUND)
        if role=="initialize":
            cmp(BOUND,1);j("0f85","invalidate")
            cmp(ENTRIES,0);j("0f85","invalidate")
            cmp(WAITS,0);j("0f84","invoke")
        c.label("invalidate");fault(8);jump("invoke")
    else:
        cmp(FAULT,0);j("0f85","invoke")
        cmp(BOUND,1);j("0f84","initialized");fault(4);jump("invoke")
        c.label("initialized")
        if role=="present":
            cmp(ENTRIES,0xffffffff);j("0f84","saturated");inc(ENTRIES)
            # RDTSC; retain current stamp in EBX/ECX across arithmetic.
            c.emit(b"\x0f\x31\x89\xc3\x89\xd1")
            cmp(VALID,0);j("0f84","save")
            # Exact one selected original wait completed since last entry.
            cmp(WINDOW_WAITS,1);j("0f85","reject")
            c.emit(b"\x2b\x05"+a(LAST_LO)+b"\x1b\x15"+a(LAST_HI)+b"\x85\xd2")
            j("0f85","reject")
            c.emit(b"\x85\xc0");j("0f84","reject")
            c.emit(b"\x3b\x05"+a(WINDOW_WAIT));j("0f82","reject")
            store(FRAME);load(WINDOW_WAIT);store(WAIT);inc(MATCHED);jump("save")
            c.label("reject");inc(REJECTED)
            c.label("save")
            c.emit(b"\x89\x1d"+a(LAST_LO)+b"\x89\x0d"+a(LAST_HI))
            put(VALID,1);put(WINDOW_WAITS,0);put(WINDOW_WAIT,0)
        elif role=="wait":
            # Capture only CPU elapsed time around the original call.
            c.emit(b"\x0f\x31");store(START_LO);c.emit(b"\x89\x15"+a(START_HI))
        else:raise PatchError("Unexpected timing role")
        jump("invoke")
    c.label("saturated");fault(2)
    c.label("invoke");c.emit(b"\x61\x9d")
    c.emit((b"\xff\x74\x24"+bytes([argc*4]))*argc)
    c.emit(b"\xe8"+_rel32(cave+len(c.data),target))
    if role=="wait":
        c.emit(b"\x9c\x60")
        cmp(FAULT,0);j("0f85","done")
        cmp(WAITS,0xffffffff);j("0f85","returned");fault(2);jump("done")
        c.label("returned");inc(WAITS)
        cmp(VALID,0);j("0f84","done")
        cmp(WINDOW_WAITS,0);j("0f85","multiple")
        c.emit(b"\x0f\x31\x2b\x05"+a(START_LO)+b"\x1b\x15"+a(START_HI)+b"\x85\xd2")
        j("0f85","multiple");c.emit(b"\x85\xc0");j("0f84","multiple")
        store(WINDOW_WAIT);put(WINDOW_WAITS,1);jump("done")
        c.label("multiple");put(WINDOW_WAITS,2);put(WINDOW_WAIT,0)
        c.label("done");c.emit(b"\x61\x9d")
    c.emit(b"\x9c\xf0\xff\x0d"+a(ACTIVE)+b"\x9d")
    c.emit(b"\xc2"+struct.pack("<H",argc*4) if argc else b"\xc3")
    return c.finish()

def payloads(cave,state,present,wait,rows):
    check_rows(present,wait,rows)
    code=bytearray();hooks=[]
    for a,t,api in (present,wait,*rows):
        va=cave+len(code);code.extend(blob(va,t,state,api));hooks.append((a,b"\xe8"+_rel32(a,va)))
    return bytes(code),hooks

def occupied(present,wait,rows):
    return [(a,5) for a,_,_ in (present,wait,*rows)]+[(t,16) for t in sorted({r[1] for r in (present,wait,*rows)})]

def spans(x,cave,state,present,wait,rows,code):
    if state%4:raise PatchError("Invalid timing alignment")
    all_spans=[(cave,len(code),True),(state,SIZE,False)]+[(a,n,True) for a,n in occupied(present,wait,rows)]
    for i,(a,n,exe) in enumerate(all_spans):
        if not mapped(x,a,n,exe) or any(a<b+m and b<a+n for b,m,_ in all_spans[:i]):
            raise PatchError("Timing spans overlap or are not mapped")
        if not exe and any(a<t+4 and t<a+n for t in x.kernel_imports):raise PatchError("Timing state intersects import")

def recipes(x,res,cave,state,present,wait,rows):
    if (present,wait,rows)!=identity(x,res):raise PatchError("Timing identities changed")
    code,hooks=payloads(cave,state,present,wait,rows);spans(x,cave,state,present,wait,rows,code)
    pad=storage_check(x,res,cave,len(code),exec=True)
    if storage_check(x,res,state,SIZE,write=True)!=bytes(SIZE):raise PatchError("Timing storage not zero")
    parts=[("code",cave,pad,code)]+[(str(i),a,x.read_va(a,5),h) for i,(a,h) in enumerate(hooks)]
    return [Recipe(MODE+"-"+name,"Passive original call timing "+name,a,old,new,category=MODE,group=MODE,
                   depends_on=[MODE+"-"+k for k,*_ in parts if k!=name]) for name,a,old,new in parts]

def validate(x,d):
    p,w,r=(d[k] for k in ("timing_present","timing_wait","timing_boundaries"));c,s=d["cave"],d["storage"]
    code,hooks=payloads(c,s,p,w,r);spans(x,c,s,p,w,r,code)
    if d["call"]!=p[0] or x.read_va(c,len(code))!=code or x.read_va(s,SIZE)!=bytes(SIZE) or any(x.read_va(a,5)!=h for a,h in hooks):
        raise PatchError("Timing payload differs")
    return hooks[0][1],code,hooks

def summarize(raw):
    if len(raw)!=SIZE:raise PatchError("Incomplete timing state")
    active,fault,bound,entries,waits,valid,llo,lhi,slo,shi,ww,wt,matched,rejected,frame,wait=struct.unpack("<16I",raw)
    if (active or fault&~FAULT_MASK or valid not in (0,1) or ww not in (0,1,2) or (ww==1)!=(wt>0)
        or valid!=int(entries>0) or matched+rejected!=max(0,entries-1) or matched>waits
        or (matched==0)!=(frame==0) or (matched==0)!=(wait==0) or wait>frame or (bound>1 and not fault&8)):
        raise PatchError("Busy or inconsistent timing state")
    return {"mode":MODE,"fault_flags":fault,"boundary_entries":bound,"presentation_entries":entries,
            "original_wait_returns":waits,"matched_intervals":matched,"rejected_intervals":rejected,
            "last_presentation_interval_ticks":frame if matched and not fault else None,
            "last_original_wait_ticks":wait if matched and not fault else None,
            "clock_rate_verified":False,"gpu_busy_time_verified":False,"completed_frames_verified":False}

def clean(v):
    if not isinstance(v,dict) or v.get("mode")!=MODE:return None
    def uint(n):return type(n)==int and 0<=n<=0xffffffff
    keys=("fault_flags","boundary_entries","presentation_entries","original_wait_returns","matched_intervals","rejected_intervals")
    if any(not uint(v.get(k)) for k in keys):return None
    fault,bound,entries,waits,matched,rejected=(v[k] for k in keys)
    if fault&~FAULT_MASK or (bound>1 and not fault&8) or matched+rejected!=max(0,entries-1) or matched>waits:return None
    names=("last_presentation_interval_ticks","last_original_wait_ticks")
    frame,wait=(v.get(k) for k in names)
    if fault or not matched:
        if frame is not None or wait is not None:return None
    elif not uint(frame) or not uint(wait) or not 0<wait<=frame:return None
    flags=("clock_rate_verified","gpu_busy_time_verified","completed_frames_verified")
    if any(v.get(k) is not False for k in flags):return None
    return {"mode":MODE,**{k:v[k] for k in (*keys,*names)},**dict.fromkeys(flags,False)}

def capture(read,state):
    raw=read(state,SIZE)
    if raw!=read(state,SIZE):raise PatchError("Timing state changed during capture")
    return summarize(raw)
