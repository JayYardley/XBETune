"""Passive observation of a game's original successful visibility query.

No new queries, waits, query IDs, GPU commands or guest control writes.
The public Cxbx model corroborates the three-argument ABI but may return
placeholder timestamps. Raw intervals are not verified GPU busy time.
"""
import struct
from .runtime_graphics import Code,u32,_rel32
from .engine_experiments import direct_target,stack_abi,storage_check
from .patch import Recipe,PatchError
from .guarded_surface_ledger import boundaries,checked_rows
from .frame_lifecycle import NAMES
from .symbols import SIGS

API="D3DDevice_GetVisibilityTestResult"
ACTIVE,FAULT,EVENTS,OK,OTHER,STATUS,PIXELS,LOW,HIGH,PREV_LOW,PREV_HIGH,BOUNDARIES=range(0,48,4)
SIZE=48
MODE="visibility_query"
# Fault bits: overlapping observed calls, saturation, changed arguments,
# invalidated device boundary. All permanently suppress result conclusions.
FAULT_MASK=15

def mapped(x,va,n,execute):
    sec=x.section_of_va(va)
    return bool(sec and sec.flags&2 and sec.executable==execute and (execute or sec.writable)
                and va+n<=sec.vaddr+min(sec.vsize,sec.raw_size) and len(x.read_va(va,n) or b"")==n)

def identity(x,res):
    if res.xbe.sha256()!=x.sha256():raise PatchError("Visibility analysis identity differs")
    matches={va for va,s in res.symbols.items() if s.base.startswith(API)}
    if len(matches)!=1:raise PatchError("Require one recognized visibility result function")
    target=next(iter(matches));sy=res.symbols[target]
    if sy.base!=API or sy.ltcg or not sy.sig or sy.sig.get("conv")!="stdcall" or sy.sig.get("params")!=SIGS[API]["params"]:
        raise PatchError("Unresolved visibility query ABI")
    calls=[];visited=0
    for fn,f in res.funcs.items():
        for call,t in f.calls:
            visited+=1
            if visited>131072:raise PatchError("Visibility inventory truncated")
            if t==target:calls.append((fn,call))
    if len(calls)!=1:raise PatchError("Require one selected original query result call")
    fn,call=calls[0]
    if direct_target(x,res,call)[1]!=target:raise PatchError("Visibility target differs")
    stack_abi(res,target,12)
    ins=res.disasm_function(fn)
    i=next((i for i,v in enumerate(ins) if v[0]==call),-1)
    if i<3 or [v[0] for v in ins[i-3:i]]!=[call-15,call-10,call-5] or any(v[1:3]!=(5,"push") for v in ins[i-3:i]):
        raise PatchError("Require three contiguous literal pushes")
    raw=x.read_va(call-15,15)
    if not raw or len(raw)!=15 or any(raw[j]!=0x68 for j in (0,5,10)):raise PatchError("Visibility arguments not exact literal pushes")
    timestamp,pixels,index=(struct.unpack_from("<I",raw,j)[0] for j in (1,6,11))
    joins=set(res.xrefs)|set(res.branch_destinations)
    if any(call-15<v<call+5 for v in joins):raise PatchError("Referenced visibility argument sequence")
    row=[call,target,index,pixels,timestamp]
    rows=boundaries(x,res)
    check_identity(row,rows)
    if not mapped(x,call-15,20,True) or not mapped(x,pixels,4,False) or not mapped(x,timestamp,8,False):raise PatchError("Query buffers not preloaded writable storage")
    return row,rows

def check_identity(row,rows):
    if not isinstance(row,list) or len(row)!=5 or any(type(v)!=int for v in row):raise PatchError("Invalid query identity")
    call,target,index,pixels,timestamp=row
    if not all(0x10000<=v<0x80000000 for v in (call,target,pixels,timestamp)) or not 0<=index<=65535 or pixels%4 or timestamp%4 or (pixels<timestamp+8 and timestamp<pixels+4):
        raise PatchError("Unsupported visibility arguments")
    checked_rows(rows)
    if call in {r[0] for r in rows}:raise PatchError("Duplicate query and boundary site")

def blob(cave,target,state,*,query=None,api=None):
    if state%4 or (query is None)==(api is None):raise PatchError("Invalid query observer")
    argc=3 if query is not None else NAMES[api][1]
    c=Code(cave)
    def a(off):return u32(state+off)
    def cmp(off,v):c.emit(b"\x81\x3d"+a(off)+u32(v))
    def inc(off):c.emit(b"\xff\x05"+a(off))
    def fault(n):c.emit(b"\xf0\x83\x0d"+a(FAULT)+bytes([n]))
    def j(op,label):c.jump(bytes.fromhex(op),label)
    def load(addr):c.emit(b"\xa1"+u32(addr))
    def store(off):c.emit(b"\xa3"+a(off))
    c.emit(b"\x9c\x60\xb8\x01\x00\x00\x00\xf0\x0f\xc1\x05"+a(ACTIVE)+b"\x85\xc0")
    j("0f84","single");fault(1);j("e9","invoke")
    c.label("single")
    if query is None:
        cmp(BOUNDARIES,0xffffffff);j("0f85","count");fault(2);j("e9","invoke")
        c.label("count");inc(BOUNDARIES)
        if NAMES[api][0]=="initialize":
            cmp(BOUNDARIES,1);j("0f85","invalidate")
            cmp(EVENTS,0);j("0f84","invoke")
        c.label("invalidate");fault(8)
    c.label("invoke");c.emit(b"\x61\x9d")
    c.emit((b"\xff\x74\x24"+bytes([argc*4]))*argc)
    c.emit(b"\xe8"+_rel32(cave+len(c.data),target))
    if query is not None:
        index,pixels,timestamp=query
        c.emit(b"\x9c\x60")
        cmp(FAULT,0);j("0f85","done")
        cmp(EVENTS,0xffffffff);j("0f85","args");fault(2);j("e9","done")
        c.label("args")
        for off,v in zip((40,44,48),(index,pixels,timestamp)):
            c.emit(b"\x81\x7c\x24"+bytes([off])+u32(v));j("0f85","changed")
        # EAX saved by PUSHAD at ESP+28. Only exact zero return permits reading
        # the original verified static output slots. All original args remain.
        c.emit(b"\x8b\x44\x24\x1c");store(STATUS);inc(EVENTS)
        c.emit(b"\x85\xc0");j("0f85","other")
        load(state+LOW);store(PREV_LOW);load(state+HIGH);store(PREV_HIGH)
        load(pixels);store(PIXELS);load(timestamp);store(LOW);load(timestamp+4);store(HIGH);inc(OK)
        j("e9","done")
        c.label("other");inc(OTHER);j("e9","done")
        c.label("changed");fault(4)
        c.label("done");c.emit(b"\x61\x9d")
    c.emit(b"\x9c\xf0\xff\x0d"+a(ACTIVE)+b"\x9d")
    c.emit(b"\xc2"+struct.pack("<H",argc*4) if argc else b"\xc3")
    return c.finish()

def payloads(cave,state,row,rows):
    check_identity(row,rows)
    code=bytearray();hooks=[]
    call,target,index,pixels,timestamp=row
    for a,t,api in [(call,target,None)]+[tuple(r) for r in rows]:
        va=cave+len(code)
        code.extend(blob(va,t,state,query=(index,pixels,timestamp) if api is None else None,api=api))
        hooks.append((a,b"\xe8"+_rel32(a,va)))
    return bytes(code),hooks

def occupied(row,rows):
    call,target,_,pixels,timestamp=row
    return [(call-15,20),(pixels,4),(timestamp,8)]+[(a,5) for a,_,_ in rows]+[(t,16) for t in sorted({target,*[r[1] for r in rows]})]

def spans(x,cave,state,row,rows,code):
    call,target,index,pixels,timestamp=row
    if state%4:raise PatchError("Invalid visibility state alignment")
    all_spans=[(cave,len(code),True),(state,SIZE,False),(call-15,20,True),(pixels,4,False),(timestamp,8,False)]
    all_spans.extend((a,5,True) for a,_,_ in rows)
    all_spans.extend((t,16,True) for t in sorted({target,*[r[1] for r in rows]}))
    for i,(va,n,exe) in enumerate(all_spans):
        if not mapped(x,va,n,exe) or any(va<b+m and b<va+n for b,m,_ in all_spans[:i]):
            raise PatchError("Invalid visibility observer spans")
        if not exe and any(va<t+4 and t<va+n for t in x.kernel_imports):raise PatchError("Visibility storage intersects imports")
    literal=b"".join(b"\x68"+u32(v) for v in (timestamp,pixels,index))
    if x.read_va(call-15,15)!=literal:raise PatchError("Visibility literal arguments differ")

def recipes(x,res,cave,state,row,rows):
    if (row,rows)!=identity(x,res):raise PatchError("Visibility identity changed")
    code,hooks=payloads(cave,state,row,rows);spans(x,cave,state,row,rows,code)
    pad=storage_check(x,res,cave,len(code),exec=True)
    if storage_check(x,res,state,SIZE,write=True)!=bytes(SIZE):raise PatchError("Visibility state must start zero")
    parts=[("code",cave,pad,code)]+[(str(i),a,x.read_va(a,5),h) for i,(a,h) in enumerate(hooks)]
    return [Recipe(MODE+"-"+name,"Passive original visibility observation "+name,a,old,new,category=MODE,group=MODE,
                   depends_on=[MODE+"-"+k for k,*_ in parts if k!=name]) for name,a,old,new in parts]

def validate(x,d):
    row=d.get("visibility_site");rows=d.get("visibility_boundaries");cave=d["cave"];state=d["storage"]
    code,hooks=payloads(cave,state,row,rows);spans(x,cave,state,row,rows,code)
    if d["call"]!=row[0] or x.read_va(cave,len(code))!=code or x.read_va(state,SIZE)!=bytes(SIZE) or any(x.read_va(a,5)!=h for a,h in hooks):
        raise PatchError("Visibility hook or zero state differs")
    return hooks[0][1],code,hooks

def summarize(raw):
    if len(raw)!=SIZE:raise PatchError("Incomplete visibility sample")
    active,fault,events,ok,other,status,pixels,lo,hi,prev_lo,prev_hi,bound=struct.unpack("<12I",raw)
    if active or fault&~FAULT_MASK or events!=ok+other or (not events and status) or (not ok and any((pixels,lo,hi,prev_lo,prev_hi))) or (ok<2 and (prev_lo or prev_hi)) or (bound>1 and not fault&8):
        raise PatchError("Busy or inconsistent visibility sample")
    now=(hi<<32)|lo;prev=(prev_hi<<32)|prev_lo
    return {"mode":MODE,"returned_calls":events,"successful_returns":ok,"other_returns":other,
            "last_return_status":status if events and not fault else None,"fault_flags":fault,"boundary_entries":bound,
            "last_success_pixels":pixels if ok and not fault else None,
            "raw_timestamp_delta":now-prev if not fault and ok>=2 and 0<prev<now and now-prev<=2**53-1 else None,
            "gpu_busy_time_verified":False,"raster_verified":False,"timestamp_units_verified":False}

def clean(v):
    if not isinstance(v,dict) or v.get("mode")!=MODE:return None
    def uint(n):return type(n)==int and 0<=n<=0xffffffff
    keys=("returned_calls","successful_returns","other_returns","fault_flags","boundary_entries")
    if any(not uint(v.get(k)) for k in keys):return None
    events,ok,other,fault,bound=(v[k] for k in keys)
    if events!=ok+other or fault&~FAULT_MASK or (bound>1 and not fault&8):return None
    status,pixels,delta=(v.get(k) for k in ("last_return_status","last_success_pixels","raw_timestamp_delta"))
    if fault:
        if any(n is not None for n in (status,pixels,delta)):return None
    elif ((not events and status is not None) or (events and (not uint(status) or (status==0 and not ok) or (status!=0 and not other)))
          or (not ok and pixels is not None) or (ok and not uint(pixels))
          or (delta is not None and (ok<2 or type(delta)!=int or not 1<=delta<=2**53-1))):return None
    flags=("gpu_busy_time_verified","raster_verified","timestamp_units_verified")
    if any(v.get(k) is not False for k in flags):return None
    return {"mode":MODE,**{k:v[k] for k in keys},"last_return_status":status,"last_success_pixels":pixels,"raw_timestamp_delta":delta,**dict.fromkeys(flags,False)}

def capture(read,state):
    raw=read(state,SIZE)
    if raw!=read(state,SIZE):raise PatchError("Visibility state changed during capture")
    return summarize(raw)
