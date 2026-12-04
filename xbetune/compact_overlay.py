"""Lightweight, opt-in, original Xbox diagnostic strip.

One verified colour-only Clear per selected presentation call. Cached
foreground rectangles, four-call clock polling, approximately one-second
updates, and one existing statistics call per update. No runtime allocation,
texture, vertex buffer, extra render target, or new import. This is a
reviewed adapter, not a universal hook: Clear semantics, render target,
thread, FP state and presentation frequency require hardware validation.
"""
import struct
from .overlay_graphics import label_rects,glyph_rects,digit_origin,STRIP_WIDTH,STRIP_HEIGHT
from .runtime_graphics import Code,u32,_rel32
from .engine_experiments import direct_target,stack_abi,storage_check
from .engine_discovery import PlacementIndex
from .presentation_trace import presentation_calls
from .patch import Recipe,PatchError

COLOR_FLAGS=0xf0
COLOR=0xffe2e9f1
HEADER=32
MAX_CODE=4096
MAX_STATE=4096
ENTRY=29
MODES=("none","basic","advanced")
LIMITS={"basic":(4096,4096),"advanced":(8192,8192)}
TOTAL,MINIMUM=32,36

def header(mode):return 40 if mode=="advanced" else HEADER
def strip_height(mode):return STRIP_HEIGHT*(2 if mode=="advanced" else 1)
def origin(x,y,s,row,col):return digit_origin(x,y+(row//2)*STRIP_HEIGHT*s,s,row%2,col)

def mode_sources(mode):
    if mode not in LIMITS:raise PatchError("Choose Basic or Advanced overlay")
    return (FPS,FREE,TOTAL,MINIMUM) if mode=="advanced" else (FPS,FREE)
# lock, frequency, window start (lo,hi), calls, fps, available MiB, rect count
LOCK,FREQ,LO,HI,CALLS,FPS,FREE,COUNT=range(0,32,4)

def labels(x,y,s,mode="basic"):
    mode_sources(mode)
    result=(label_rects("XBETUNE",x+2*s,y+9*s,s)
            +label_rects("FPS",x+34*s,y+s,s)
            +label_rects("FREE",x+65*s,y+s,s))
    if mode=="advanced":
        result+=label_rects("RAM",x+34*s,y+(STRIP_HEIGHT+1)*s,s)
        result+=label_rects("MIN",x+65*s,y+(STRIP_HEIGHT+1)*s,s)
    return result

def initial_state(x,y,s,mode="basic"):
    fixed=labels(x,y,s,mode)
    initial=struct.pack("<8I",0,0,0,0,0,0xffffffff,0xffffffff,len(fixed))
    if mode=="advanced":initial+=u32(0xffffffff)*2
    return initial+b"".join(struct.pack("<4i",*r) for r in fixed)+bytes(len(mode_sources(mode))*21*16)

def blob(cave,target,clear,qpc,qpf,stats,state,x,y,scale,flags=COLOR_FLAGS,*,mode="basic"):
    if scale not in (1,2) or flags!=COLOR_FLAGS or min(x,y)<0 or x>1920 or y>1080:raise PatchError("Unsupported compact overlay configuration")
    sources=mode_sources(mode);h=header(mode)
    fixed=len(labels(x,y,scale,mode));c=Code(cave);tables=[]
    def addr(k):return u32(state+k)
    def mov(k,n):c.emit(b"\xc7\x05"+addr(k)+u32(n))
    c.emit(b"\x9c\x60\xfc\xb8\x01\x00\x00\x00\x87\x05"+addr(LOCK)+b"\x85\xc0")
    c.jump(b"\x0f\x85","done")
    # Cache the validated frequency, or stop sampling if unavailable.
    c.emit(b"\xa1"+addr(FREQ)+b"\x83\xf8\xff")
    c.jump(b"\x0f\x84","draw")
    c.emit(b"\x85\xc0");c.jump(b"\x0f\x85","running")
    c.emit(b"\xff\x15"+u32(qpf)+b"\x85\xd2")
    c.jump(b"\x0f\x85","bad_frequency")
    c.emit(b"\x85\xc0");c.jump(b"\x0f\x84","bad_frequency")
    c.emit(b"\x3d"+u32(1000000000));c.jump(b"\x0f\x87","bad_frequency")
    c.emit(b"\xa3"+addr(FREQ)+b"\xff\x15"+u32(qpc)+b"\xa3"+addr(LO)+b"\x89\x15"+addr(HI))
    c.jump(b"\xe9","sample_ram")
    c.label("bad_frequency");mov(FREQ,0xffffffff);c.jump(b"\xe9","rebuild")
    c.label("running")
    c.emit(b"\xff\x05"+addr(CALLS)+b"\xf6\x05"+addr(CALLS)+b"\x03")
    c.jump(b"\x0f\x85","draw")
    c.emit(b"\xff\x15"+u32(qpc)+b"\x89\xc6\x89\xd7\x2b\x05"+addr(LO)+b"\x1b\x15"+addr(HI)+b"\x85\xd2")
    c.jump(b"\x0f\x85","clock_reset")
    c.emit(b"\x3b\x05"+addr(FREQ))
    c.jump(b"\x0f\x82","draw")
    c.emit(b"\x89\xc1\xa1"+addr(CALLS)+b"\xf7\x25"+addr(FREQ)+b"\x39\xca")
    c.jump(b"\x0f\x83","clock_reset")
    c.emit(b"\xf7\xf1\x3d"+u32(999));c.jump(b"\x0f\x87","clock_reset")
    c.emit(b"\xa3"+addr(FPS));c.jump(b"\xe9","reset_window")
    c.label("clock_reset");mov(FPS,0xffffffff)
    c.label("reset_window")
    c.emit(b"\x89\x35"+addr(LO)+b"\x89\x3d"+addr(HI));mov(CALLS,0)
    c.label("sample_ram")
    # Zeroed, fixed 36-byte stack structure; status and range checked.
    mov(FREE,0xffffffff)
    if mode=="advanced":mov(TOTAL,0xffffffff)
    c.emit(b"\x83\xec\x24\x89\xe7\x31\xc0\xb9\x09\x00\x00\x00\xfc\xf3\xab\xc7\x04\x24\x24\x00\x00\x00\x54\xff\x15"+u32(stats)+b"\x85\xc0")
    c.jump(b"\x0f\x85","ram_done")
    c.emit(b"\x83\x3c\x24\x24");c.jump(b"\x0f\x85","ram_done")
    c.emit(b"\x8b\x54\x24\x04\x85\xd2");c.jump(b"\x0f\x84","ram_done")
    c.emit(b"\x81\xfa"+u32(65536));c.jump(b"\x0f\x87","ram_done")
    c.emit(b"\x8b\x44\x24\x08\x39\xd0");c.jump(b"\x0f\x87","ram_done")
    c.emit(b"\xc1\xe8\x08\xa3"+addr(FREE))
    if mode=="advanced":
        c.emit(b"\xc1\xea\x08\x89\x15"+addr(TOTAL)+b"\x3b\x05"+addr(MINIMUM))
        c.jump(b"\x0f\x83","ram_done")
        c.emit(b"\xa3"+addr(MINIMUM))
    c.label("ram_done");c.emit(b"\x83\xc4\x24")
    c.label("rebuild")
    mov(COUNT,fixed)
    c.emit(b"\xbf"+u32(state+h+fixed*16)+b"\xfc")
    # Rebuild six digits once per update. Each table entry uses 29 bytes
    # rather than 116; all coordinates are relative to the small strip.
    for row,source in enumerate(sources):
        for col,div in enumerate((100,10,1)):
            tag=f"{row}_{col}"
            c.emit(b"\xa1"+addr(source)+b"\x83\xf8\xff")
            c.jump(b"\x0f\x84","dash"+tag)
            c.emit(b"\x31\xd2\xb9"+u32(div)+b"\xf7\xf1")
            if col:c.emit(b"\x31\xd2\xb9\x0a\x00\x00\x00\xf7\xf1\x89\xd0")
            c.jump(b"\xe9","digit"+tag)
            c.label("dash"+tag);c.emit(b"\xb8\x0a\x00\x00\x00")
            c.label("digit"+tag)
            c.emit(b"\x6b\xc0"+bytes([ENTRY])+b"\x05");tables.append((len(c.data),row,col));c.emit(bytes(4))
            c.emit(b"\x89\xc6");c.jump(b"\xe8","append")
    c.label("draw")
    # Single colour-only operation, no background fill and no depth/stencil.
    c.emit(b"\x6a\x00\x6a\x00\x68"+u32(COLOR)+b"\x68"+u32(flags)+b"\x68"+u32(state+h)+b"\xff\x35"+addr(COUNT))
    c.emit(b"\xe8"+_rel32(cave+len(c.data),clear))
    mov(LOCK,0)
    c.label("done");c.emit(b"\x61\x9d\xe9")
    c.emit(_rel32(cave+len(c.data)-1,target))
    c.label("append")
    c.emit(b"\x0f\xb6\x0e\x46\x01\x0d"+addr(COUNT))
    c.label("rect")
    for origin in (x,y,x,y):
        c.emit(b"\x0f\xb6\x06\x46\x05"+u32(origin)+b"\xab")
    c.emit(b"\x49");c.jump(b"\x0f\x85","rect")
    c.emit(b"\xc3")
    instructions=len(c.data);result=bytearray(c.finish())
    for off,row,col in tables:
        struct.pack_into("<I",result,off,cave+len(result))
        for digit in range(11):
            rects=glyph_rects(digit,*origin(0,0,scale,row,col),scale)
            result.extend(bytes([len(rects)])+b"".join(bytes(r) for r in rects)+bytes((7-len(rects))*4))
    max_code,max_state=LIMITS[mode]
    if len(result)>max_code or len(initial_state(x,y,scale,mode))>max_state:raise PatchError("Overlay budget exceeded")
    return bytes(result),instructions

def named_clear(res):
    # Restrict to conventional named, non-LTCG six-argument Clear.
    candidates=[]
    for va,f in res.funcs.items():
        name=(f.name or "").lower().replace("_","").split("@")[0]
        if name not in ("d3ddeviceclear","idirect3ddevice8clear","d3dclear"):continue
        try:stack_abi(res,va,24)
        except (PatchError,ValueError):continue
        candidates.append(va)
    if len(candidates)!=1:raise PatchError("Requires one named conventional Clear function with consistent RET 24")
    return candidates[0]

def imports(x):
    slots=[]
    for ordinal in (126,127,181):
        found=[v for v,o in x.kernel_imports.items() if o==ordinal]
        if len(found)!=1:raise PatchError("Requires existing unique timing and memory-statistics imports")
        va=found[0];sec=x.section_of_va(va)
        if not sec or not sec.flags&2 or x.read_va(va,4) is None:raise PatchError("Required import is not preloaded and file backed")
        slots.append(va)
    return slots

def identity(x,res):
    if res.xbe.sha256()!=x.sha256():raise PatchError("Scan the exact executable first")
    calls=presentation_calls(res)
    if len(calls)!=1:raise PatchError("Requires a unique named presentation call")
    call=calls[0];old,target=direct_target(x,res,call);clear=named_clear(res)
    name=(res.funcs[target].name or "").lower().replace("_","").split("@")[0]
    if name not in ("d3ddevicepresent","d3ddeviceswap","idirect3ddevice8present","idirect3ddevice8swap"):raise PatchError("Unsupported presentation adapter")
    if clear==target or any(call<v<call+5 for v in set(res.xrefs)|set(res.branch_destinations)):raise PatchError("Unsupported presentation hook")
    return call,old,target,clear,imports(x)

def recipes(x,res,call,cave,state,clear,origin_x,origin_y,scale,flags,width,height,*,mode="basic"):
    site,old,target,callee,slots=identity(x,res)
    if call!=site or clear!=callee:raise PatchError("Selected hook or Clear differs from recognized identity")
    if min(origin_x,origin_y)<0 or origin_x+STRIP_WIDTH*scale>width or origin_y+strip_height(mode)*scale>height or state%4:raise PatchError("Overlay exceeds verified target or storage is unaligned")
    payload,_=blob(cave,target,clear,*slots,state,origin_x,origin_y,scale,flags,mode=mode)
    data=initial_state(origin_x,origin_y,scale,mode)
    pad=storage_check(x,res,cave,len(payload),exec=True);before=storage_check(x,res,state,len(data),write=True)
    spans=[(call,5),(cave,len(payload)),(state,len(data)),*[(v,4) for v in slots]]
    for i,(va,n) in enumerate(spans):
        sec=x.section_of_va(va)
        if not sec or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size) or (i==2 and sec.executable):raise PatchError("Requires disjoint preloaded code and writable data")
        if any(va<b+m and b<va+n for b,m in spans[:i]):raise PatchError("Overlay spans overlap")
    key=f"compact-overlay-{call:x}" if mode=="basic" else f"advanced-overlay-{call:x}"
    members=[("state",state,before,data),("code",cave,pad,payload),("hook",call,old,b"\xe8"+_rel32(call,cave))]
    return [Recipe(key+"-"+name,"Optional compact FPS and free RAM diagnostics",va,a,b,category="diagnostics",group=key,depends_on=[key+"-"+other for other,*_ in members if other!=name]) for name,va,a,b in members]

def suggest(x,res,origin_x=16,origin_y=16,scale=2,width=640,height=480,*,mode="basic"):
    call,_,target,clear,slots=identity(x,res)
    n=len(blob(call,target,clear,*slots,call,origin_x,origin_y,scale,mode=mode)[0]);size=len(initial_state(origin_x,origin_y,scale,mode))
    avoid=[(call,call+5)]+[(v,v+4) for v in slots];idx=PlacementIndex(res)
    for cave in idx.find(n,executable=True,exclude=avoid,limit=12):
        for state in idx.find(size,writable=True,exclude=avoid+[(cave,cave+n)],limit=12):
            try:
                recs=recipes(x,res,call,cave,state,clear,origin_x,origin_y,scale,COLOR_FLAGS,width,height,mode=mode)
                return (call,cave,state,clear),recs,{"code_bytes":n,"state_bytes":size,"clear_calls_per_present":1}
            except (PatchError,ValueError):continue
    raise PatchError("Insufficient verified preloaded code or data padding. Expanded storage requires a separate loader control first.")
