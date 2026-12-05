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
# Geometry tuple is already persisted in every reviewed overlay descriptor.
# Use a distinct tuple for the compact profile so historical payloads and
# heartbeat addresses reconstruct byte-for-byte without a schema migration.
COMPACT_GEOMETRY=(40,36,1)
COMPACT_COLOR=0xffc5e9e8

def compact_profile(x,y,s):return (x,y,s)==COMPACT_GEOMETRY

def compact_digit_rects(digit):
    from .overlay_graphics import DIGITS
    # 6x9, seven segments, one pixel stroke. Same seven-rectangle maximum
    # and 29-byte table entry as the original renderer.
    segments={"a":(1,0,5,1),"b":(5,1,6,4),"c":(5,5,6,8),"d":(1,8,5,9),
              "e":(0,5,1,8),"f":(0,1,1,4),"g":(1,4,5,5)}
    return [r for key,r in segments.items() if key in DIGITS[digit]]

def compact_labels(x,y,mode):
    def row(text,i,col):return label_rects(text,x+2+48*col,y+14+13*i,1)
    groups=[(0,label_rects("XBETUNE",x+2,y+1,1)+[(x+2,y+8,x+94,y+9)]),
            (1,row("FPS",0,0)),(2,row("FREE",0,1))]
    if mode=="advanced":
        groups.extend([(2,row("RAM",1,0)),(2,row("MIN",1,1)),(4,row("MS",2,0)),
                       (8,row("FBEST",3,0)),(16,row("FAIL",3,1)),
                       (4,label_rects("MS",x+80,y+77,1)+[(x+2,y+91,x+74,y+92)])])
    return groups
HEADER=32
MAX_CODE=4096
MAX_STATE=4096
ENTRY=29
MODES=("none","basic","advanced")
LIMITS={"basic":(4096,4096),"advanced":(12288,12288)}

def check_budget(mode,code_bytes,state_bytes):
    max_code,max_state=LIMITS[mode]
    if not 0<code_bytes<=max_code or not 0<state_bytes<=max_state:
        raise PatchError(f"Overlay budget: code {code_bytes}/{max_code} bytes, state {state_bytes}/{max_state} bytes")
    from .xploder_adapter import shared_plan
    return shared_plan([("overlay-code","code",code_bytes),("overlay-state","data",state_bytes)])
TOTAL,MINIMUM,FRAME_MS,CPU,FB_EST,FAIL,PREV_LO,PREV_HI=range(32,64,4)
OBS=64
HISTORY=80
HISTORY_COUNT=24
ADV_HEADER=HISTORY+4*HISTORY_COUNT
GRAPH_HEIGHT=26
HEARTBEAT_OFFLINE=0xffe34b4b
HEARTBEAT_CONNECTED=0xff36d36b
HEARTBEAT_WORDS=8
# sequence (host-owned); seen, expiry tick, last tick, clock seen, status (guest-owned)
HB_SEQ,HB_SEEN,HB_LO,HB_HI,HB_LAST_LO,HB_LAST_HI,HB_CLOCK,HB_STATUS=range(0,32,4)

def header(mode):return ADV_HEADER if mode=="advanced" else HEADER
def strip_height(mode):return STRIP_HEIGHT*4+GRAPH_HEIGHT if mode=="advanced" else STRIP_HEIGHT
def origin(x,y,s,row,col):
    if compact_profile(x,y,s):return x+25+48*(row%2)+7*col,y+12+13*(row//2)
    return digit_origin(x,y+(row//2)*STRIP_HEIGHT*s,s,row%2,col)

def mode_sources(mode):
    if mode not in LIMITS:raise PatchError("Choose Basic or Advanced overlay")
    return (FPS,FREE,TOTAL,MINIMUM,FRAME_MS,CPU,FB_EST,FAIL) if mode=="advanced" else (FPS,FREE)
# lock, frequency, window start (lo,hi), calls, fps, available MiB, rect count
LOCK,FREQ,LO,HI,CALLS,FPS,FREE,COUNT=range(0,32,4)

def labels(x,y,s,mode="basic"):
    mode_sources(mode)
    if compact_profile(x,y,s):return [r for _,rs in compact_labels(x,y,mode) for r in rs]
    result=(label_rects("XBETUNE",x+2*s,y+9*s,s)
            +label_rects("FPS",x+34*s,y+s,s)
            +label_rects("FREE",x+65*s,y+s,s))
    if mode=="advanced":
        for i,pair in enumerate((("RAM","MIN"),("MS","CPU"),("FBEST","FAIL")),1):
            for col,label in enumerate(pair):
                result+=label_rects(label,x+(34+31*col)*s,y+(i*STRIP_HEIGHT+1)*s,s)
        result+=label_rects("MS",x+2*s,y+(4*STRIP_HEIGHT+1)*s,s)
    return result

def metric_bit(source):
    return {FPS:1,FREE:2,TOTAL:2,MINIMUM:2,FRAME_MS:4,FB_EST:8,FAIL:16}.get(source,0)

def metric_labels(x,y,s,mode):
    if compact_profile(x,y,s):return compact_labels(x,y,mode)
    groups=[(0,label_rects("XBETUNE",x+2*s,y+9*s,s)),(1,label_rects("FPS",x+34*s,y+s,s)),(2,label_rects("FREE",x+65*s,y+s,s))]
    if mode=="advanced":
        for i,pair in enumerate(((("RAM",2),("MIN",2)),(("MS",4),("CPU",0)),(("FBEST",8),("FAIL",16))),1):
            for col,(label,bit) in enumerate(pair):
                if bit:groups.append((bit,label_rects(label,x+(34+31*col)*s,y+(i*STRIP_HEIGHT+1)*s,s)))
        groups.append((4,label_rects("MS",x+2*s,y+(4*STRIP_HEIGHT+1)*s,s)))
    return groups

def initial_state(x,y,s,mode="basic",*,fb_est=None,heartbeat=False,observability=False,live_default=None):
    if live_default is not None and (type(live_default)!=int or live_default not in (0,1,2) or mode!="advanced" or not observability):raise PatchError("Live mode requires observable advanced-capacity payload")
    fixed=labels(x,y,s,mode)
    initial=struct.pack("<8I",0,0,0,0,0,0xffffffff,0xffffffff,len(fixed))
    if mode=="advanced":
        if fb_est is not None and (type(fb_est)!=int or not 0<=fb_est<=999):raise PatchError("Invalid framebuffer estimate")
        initial+=u32(0xffffffff)*4+u32(0xffffffff if fb_est is None else fb_est)+u32(0xffffffff)
        initial+=bytes(24)+u32(0xffffffff)*HISTORY_COUNT
    initial+=b"".join(struct.pack("<4i",*r) for r in fixed)+bytes((len(mode_sources(mode))*21+(HISTORY_COUNT if mode=="advanced" else 0))*16)
    if heartbeat:
        # PC label is the connection indicator. Geometry is outside the
        # numeric rectangle cache and never rewritten by the cache builder.
        initial+=bytes(HEARTBEAT_WORDS*4)+b"".join(struct.pack("<4i",*r) for r in heartbeat_rects(x,y,s))
    if observability:initial+=bytes(12)
    if live_default is not None:initial+=struct.pack("<III",0xffffffff,0xffffffff,0)
    return initial

def observation_offset(x,y,s,mode,heartbeat=False):
    return len(initial_state(x,y,s,mode,heartbeat=heartbeat))

def live_offset(x,y,s,mode,heartbeat=False):
    return observation_offset(x,y,s,mode,heartbeat)+12

def heartbeat_rects(x,y,s):
    return label_rects("PC",x+84,y+1,1) if compact_profile(x,y,s) else label_rects("PC",x+2*s,y+s,s)

def heartbeat_offset(x,y,s,mode):
    return len(initial_state(x,y,s,mode))

def emit_heartbeat(c,cave,clear,qpc,state,x,y,scale,flags,mode,metrics_va=None):
    """Observe one dedicated sequence word with guest-clock expiry.

    The producer may only write HB_SEQ. The other words are guest-owned.
    No network thread, additional buffer or generic memory-write API.
    """
    base=state+heartbeat_offset(x,y,scale,mode)
    def a(k):return u32(base+k)
    def setword(k,n):c.emit(b"\xc7\x05"+a(k)+u32(n))
    if qpc is not None:
        # Frequency was checked by the normal overlay initialization.
        c.emit(b"\xa1"+u32(state+FREQ)+b"\x85\xc0")
        c.jump(b"\x0f\x84","hb_invalid")
        c.emit(b"\x3d"+u32(1000000000))
        c.jump(b"\x0f\x87","hb_invalid")
        c.emit(b"\xff\x15"+u32(qpc)+b"\x89\xc6\x89\xd7")
        # Detect backward clock movement using all 64 bits.
        c.emit(b"\x83\x3d"+a(HB_CLOCK)+b"\x00")
        c.jump(b"\x0f\x84","hb_first")
        c.emit(b"\x2b\x05"+a(HB_LAST_LO)+b"\x1b\x15"+a(HB_LAST_HI))
        c.jump(b"\x0f\x82","hb_invalid")
        c.emit(b"\x09\xd0") # equal/stalled tick is not an active clock
        c.jump(b"\x0f\x84","hb_invalid")
        c.jump(b"\xe9","hb_clock_ready")
        c.label("hb_first");setword(HB_CLOCK,1)
        c.label("hb_clock_ready")
        c.emit(b"\x89\x35"+a(HB_LAST_LO)+b"\x89\x3d"+a(HB_LAST_HI))
        c.emit(b"\xa1"+a(HB_SEQ)+b"\x85\xc0")
        c.jump(b"\x0f\x84","hb_invalid")
        c.emit(b"\x3b\x05"+a(HB_SEEN))
        c.jump(b"\x0f\x84","hb_age")
        c.emit(b"\xa3"+a(HB_SEEN)+b"\x89\x35"+a(HB_LO)+b"\x89\x3d"+a(HB_HI))
        setword(HB_STATUS,1);c.jump(b"\xe9","hb_color")
        c.label("hb_age")
        c.emit(b"\x89\xf0\x89\xfa\x2b\x05"+a(HB_LO)+b"\x1b\x15"+a(HB_HI)+b"\x85\xd2")
        c.jump(b"\x0f\x85","hb_expired")
        c.emit(b"\x6b\x0d"+u32(state+FREQ)+b"\x03\x39\xc8")
        c.jump(b"\x0f\x82","hb_color")
        c.label("hb_expired");setword(HB_STATUS,0);c.jump(b"\xe9","hb_color")
        c.label("hb_invalid")
        c.emit(b"\xa1"+a(HB_SEQ)+b"\xa3"+a(HB_SEEN))
        setword(HB_CLOCK,0);setword(HB_STATUS,0)
    else:
        # No verified clock: never claim a fresh connection.
        setword(HB_CLOCK,0);setword(HB_STATUS,0)
    c.label("hb_color")
    if metrics_va is not None:
        c.emit(b"\xf7\x05"+u32(metrics_va)+u32(32));c.jump(b"\x0f\x84","hb_hidden")
    c.emit(b"\xb8"+u32(HEARTBEAT_OFFLINE)+b"\x83\x3d"+a(HB_STATUS)+b"\x01")
    c.jump(b"\x0f\x85","hb_draw")
    c.emit(b"\xb8"+u32(HEARTBEAT_CONNECTED))
    c.label("hb_draw")
    c.emit(b"\x6a\x00\x6a\x00\x50\x68"+u32(flags)+b"\x68"+u32(base+HEARTBEAT_WORDS*4)+b"\x68"+u32(len(heartbeat_rects(x,y,scale))))
    c.emit(b"\xe8"+_rel32(cave+len(c.data),clear))
    if metrics_va is not None:c.label("hb_hidden")

def blob(cave,target,clear,qpc,qpf,stats,state,x,y,scale,flags=COLOR_FLAGS,*,mode="basic",observe_alloc=False,heartbeat=False,observability=False,gate_va=None,metrics_va=None,live_default=None,preserve_fp=False,draw_after=0):
    if type(draw_after)!=int or not 0<=draw_after<=600 or (draw_after and (not observability or live_default is None)):raise PatchError("Invalid drawing startup guard")
    if live_default is not None:
        if type(live_default)!=int or live_default not in (0,1,2) or mode!="advanced" or not observability or metrics_va is not None:raise PatchError("Invalid live overlay mode contract")
        live=state+live_offset(x,y,scale,mode,heartbeat);metrics_va=live+8
    if live_default is None and metrics_va is not None and (gate_va is None or metrics_va!=gate_va+4):raise PatchError("Invalid metric control location")
    if scale not in (1,2) or flags!=COLOR_FLAGS or min(x,y)<0 or x>1920 or y>1080:raise PatchError("Unsupported compact overlay configuration")
    if qpc is None and qpf is not None:raise PatchError("Frequency without counter")
    sources=mode_sources(mode);h=header(mode)
    fixed=len(labels(x,y,scale,mode));c=Code(cave);tables=[];label_tables=[]
    def addr(k):return u32(state+k)
    def mov(k,n):c.emit(b"\xc7\x05"+addr(k)+u32(n))
    c.emit(b"\x9c\x60\xfc\xb8\x01\x00\x00\x00\x87\x05"+addr(LOCK)+b"\x85\xc0")
    c.jump(b"\x0f\x85","done")
    if preserve_fp:
        # Save x87 register stack, status and original control word. FNSAVE
        # uses a 108-byte i386 image and resets x87; reload the caller\x27s
        # control word for the reviewed Clear conversion routines.
        c.emit(b"\x83\xec\x6c\xdd\x34\x24\xd9\x2c\x24")
    if observability:
        obs=state+observation_offset(x,y,scale,mode,heartbeat)
        c.emit(b"\xff\x05"+u32(obs))  # acquired entry, modulo 2^32
    if live_default is not None:
        if gate_va is not None:
            c.emit(b"\x83\x3d"+u32(gate_va-48)+b"\x02");c.jump(b"\x0f\x85","unlock")
        # Host owns one aligned command word. Guest snapshots it once per
        # acquired hook, and owns the accepted mode and derived mask.
        c.emit(b"\xa1"+u32(live)+b"\x83\xf8\x02");c.jump(b"\x0f\x86","live_valid")
        c.emit(b"\x83\xf8\xff");c.jump(b"\x0f\x85","live_invalid")
        if gate_va is None:c.emit(b"\xb8"+u32(live_default))
        else:c.emit(b"\xa1"+u32(gate_va))
        c.emit(b"\x83\xf8\x02");c.jump(b"\x0f\x86","live_valid")
        c.label("live_invalid");c.emit(b"\x31\xc0")
        c.label("live_valid");c.emit(b"\x3b\x05"+u32(live+4));c.jump(b"\x0f\x84","live_unchanged")
        c.emit(b"\xa3"+u32(live+4)+b"\x85\xc0");c.jump(b"\x0f\x84","live_none")
        c.emit(b"\x83\xf8\x01");c.jump(b"\x0f\x84","live_basic")
        c.emit(b"\xc7\x05"+u32(metrics_va)+u32(63));c.jump(b"\xe9","rebuild")
        c.label("live_basic");c.emit(b"\xc7\x05"+u32(metrics_va)+u32(35));c.jump(b"\xe9","rebuild")
        c.label("live_none");c.emit(b"\xc7\x05"+u32(metrics_va)+u32(0));c.jump(b"\xe9","rebuild")
        c.label("live_unchanged")
    elif metrics_va is not None:
        # Do not construct the first rectangle cache before the immutable
        # startup mask is published. Passive sampling continues afterward.
        c.emit(b"\x83\x3d"+u32(gate_va-48)+b"\x02");c.jump(b"\x0f\x85","unlock")
    if qpc is not None:
        # Cache the validated frequency, or stop sampling if unavailable.
        c.emit(b"\xa1"+addr(FREQ)+b"\x83\xf8\xff")
        c.jump(b"\x0f\x84","draw")
        c.emit(b"\x85\xc0");c.jump(b"\x0f\x85","running")
        if qpf is None:
            # KeQueryInterruptTime (125) returns 100 ns units, coarse tick
            # resolution. Frame interval estimates may be quantized.
            c.emit(b"\xb8"+u32(10000000)+b"\x31\xd2")
        else:c.emit(b"\xff\x15"+u32(qpf)+b"\x85\xd2")
        c.jump(b"\x0f\x85","bad_frequency")
        c.emit(b"\x85\xc0");c.jump(b"\x0f\x84","bad_frequency")
        c.emit(b"\x3d"+u32(1000000000));c.jump(b"\x0f\x87","bad_frequency")
        c.emit(b"\xa3"+addr(FREQ)+b"\xff\x15"+u32(qpc)+b"\xa3"+addr(LO)+b"\x89\x15"+addr(HI))
        if mode=="advanced":c.emit(b"\xa3"+addr(PREV_LO)+b"\x89\x15"+addr(PREV_HI))
        c.jump(b"\xe9","sample_ram")
        c.label("bad_frequency");mov(FREQ,0xffffffff);c.jump(b"\xe9","rebuild")
        c.label("running")
        c.emit(b"\xff\x05"+addr(CALLS))
        if mode=="basic":
            c.emit(b"\xf6\x05"+addr(CALLS)+b"\x03")
            c.jump(b"\x0f\x85","draw")
        c.emit(b"\xff\x15"+u32(qpc)+b"\x89\xc6\x89\xd7")
        if mode=="advanced":
            # Each interval uses the full counter delta, not the reciprocal
            # of the averaged FPS. Clamp valid intervals to 999 ms; invalid
            # counter movement inserts a missing sample. No per-frame allocation.
            c.emit(b"\x2b\x05"+addr(PREV_LO)+b"\x1b\x15"+addr(PREV_HI)+b"\x89\x35"+addr(PREV_LO)+b"\x89\x3d"+addr(PREV_HI)+b"\x85\xd2")
            c.jump(b"\x0f\x85","invalid_interval")
            c.emit(b"\xb9"+u32(1000)+b"\xf7\xe1\x3b\x15"+addr(FREQ))
            c.jump(b"\x0f\x83","invalid_interval")
            c.emit(b"\xf7\x35"+addr(FREQ)+b"\x3d"+u32(999))
            c.jump(b"\x0f\x86","record_interval")
            c.emit(b"\xb8"+u32(999));c.jump(b"\xe9","record_interval")
            c.label("invalid_interval");c.emit(b"\xb8"+u32(0xffffffff))
            c.label("record_interval");c.emit(b"\xa3"+addr(FRAME_MS)+b"\x56\x57\xbe"+addr(HISTORY+4)+b"\xbf"+addr(HISTORY)+b"\xb9"+u32(HISTORY_COUNT-1)+b"\xfc\xf3\xa5\xab\x5f\x5e")
            c.emit(b"\x89\xf0\x89\xfa")
        c.emit(b"\x2b\x05"+addr(LO)+b"\x1b\x15"+addr(HI)+b"\x85\xd2")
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
    else:
        # No timing import: sample on first and every 64th selected call.
        # Do not turn presentation counts into time or FPS.
        mov(FREQ,0xffffffff)
        c.emit(b"\xff\x05"+addr(CALLS)+b"\xa1"+addr(CALLS)+b"\x48\xa9"+u32(63))
        c.jump(b"\x0f\x85","draw")
    c.label("sample_ram")
    # Zeroed, fixed 36-byte stack structure; status and range checked.
    mov(FREE,0xffffffff)
    if mode=="advanced":mov(TOTAL,0xffffffff)
    if stats is not None:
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
    if mode=="advanced" and observe_alloc:
        # Selected allocator only. Don't show a zero count before a return.
        mov(FAIL,0xffffffff)
        c.emit(b"\x83\x3d"+addr(OBS+8)+b"\x00")
        c.jump(b"\x0f\x84","failure_ready")
        c.emit(b"\xa1"+addr(OBS+12)+b"\x3d"+u32(999))
        c.jump(b"\x0f\x86","failure_value")
        c.emit(b"\xb8"+u32(999))
        c.label("failure_value");c.emit(b"\xa3"+addr(FAIL))
        c.label("failure_ready")
    if metrics_va is None:
        mov(COUNT,fixed)
        c.emit(b"\xbf"+u32(state+h+fixed*16)+b"\xfc")
    else:
        # Rebuild one compact rectangle list; each immutable label group
        # resides in the injected code table, never in overwritten cache.
        mov(COUNT,0);c.emit(b"\xbf"+u32(state+h)+b"\xfc")
        for i,(bit,rects) in enumerate(metric_labels(x,y,scale,mode)):
            if live_default is not None and i>=3:
                c.emit(b"\x83\x3d"+u32(live+4)+b"\x02");c.jump(b"\x0f\x85","label_skip"+str(i))
            if bit:
                c.emit(b"\xf7\x05"+u32(metrics_va)+u32(bit));c.jump(b"\x0f\x84","label_skip"+str(i))
            c.emit(b"\xbe");label_tables.append((len(c.data),rects));c.emit(bytes(4))
            c.emit(b"\xb9"+u32(len(rects)*4)+b"\xf3\xa5\x81\x05"+addr(COUNT)+u32(len(rects)))
            if bit:c.label("label_skip"+str(i))
    # All digits share one compact table. Per-digit origins are loaded
    # after division; EBX and EDX survive the local append helper.
    for row,source in enumerate(sources):
        if compact_profile(x,y,scale) and source==CPU:continue
        if metrics_va is not None:
            bit=metric_bit(source)
            if bit==0:continue # CPU has no real measurement yet.
            if live_default is not None and row>=2:
                c.emit(b"\x83\x3d"+u32(live+4)+b"\x02");c.jump(b"\x0f\x85","metric_skip"+str(row))
            c.emit(b"\xf7\x05"+u32(metrics_va)+u32(bit));c.jump(b"\x0f\x84","metric_skip"+str(row))
        for col,div in enumerate((100,10,1)):
            tag=f"{row}_{col}"
            c.emit(b"\xa1"+addr(source)+b"\x83\xf8\xff")
            c.jump(b"\x0f\x84","dash"+tag)
            c.emit(b"\x31\xd2\xb9"+u32(div)+b"\xf7\xf1")
            if col:c.emit(b"\x31\xd2\xb9\x0a\x00\x00\x00\xf7\xf1\x89\xd0")
            c.jump(b"\xe9","digit"+tag)
            c.label("dash"+tag);c.emit(b"\xb8\x0a\x00\x00\x00")
            c.label("digit"+tag)
            c.emit(b"\x6b\xc0"+bytes([ENTRY])+b"\x05");tables.append(len(c.data));c.emit(bytes(4))
            ox,oy=origin(x,y,scale,row,col)
            c.emit(b"\x89\xc6\xbb"+u32(ox)+b"\xba"+u32(oy));c.jump(b"\xe8","append")
        if metrics_va is not None:c.label("metric_skip"+str(row))
    if mode=="advanced":
        if metrics_va is not None:
            c.emit(b"\xf7\x05"+u32(metrics_va)+u32(4));c.jump(b"\x0f\x84","graph_skip")
        # Last 24 presentation intervals, refreshed with numeric geometry.
        # Graph scale: 4 ms/pixel, clipped at 100 ms. Missing samples blank.
        bottom=y+91 if compact_profile(x,y,scale) else y+(4*STRIP_HEIGHT+25)*scale
        for i in range(HISTORY_COUNT):
            label="bar_done"+str(i)
            c.emit(b"\xa1"+addr(HISTORY+i*4)+b"\x83\xf8\xff");c.jump(b"\x0f\x84",label)
            c.emit(b"\xc1\xe8\x02\x40\x83\xf8\x19")
            c.jump(b"\x0f\x86","bar_height"+str(i))
            c.emit(b"\xb8"+u32(25));c.label("bar_height"+str(i))
            if scale==2:c.emit(b"\x01\xc0")
            c.emit(b"\xba"+u32(bottom)+b"\x29\xc2")
            left=x+2+3*i if compact_profile(x,y,scale) else x+(24+3*i)*scale
            c.emit(b"\xb8"+u32(left)+b"\xab\x89\xd0\xab\xb8"+u32(left+2*scale)+b"\xab\xb8"+u32(bottom)+b"\xab\xff\x05"+addr(COUNT))
            c.label(label)
        if metrics_va is not None:c.label("graph_skip")
    c.label("draw")
    if draw_after:
        # Count selected hook entries, not verified displayed frames.
        c.emit(b"\x81\x3d"+u32(obs)+u32(draw_after));c.jump(b"\x0f\x82","unlock")
    if live_default is not None:
        c.emit(b"\x83\x3d"+u32(live+4)+b"\x00");c.jump(b"\x0f\x84","unlock")
    elif gate_va is not None:
        if type(gate_va)!=int or gate_va%4 or not 0x10030<=gate_va<=0x7ffffffc:raise PatchError("Invalid startup visibility gate")
        c.emit(b"\x83\x3d"+u32(gate_va-48)+b"\x02")
        c.jump(b"\x0f\x85","unlock")
        c.emit(b"\x83\x3d"+u32(gate_va)+b"\x01")
        c.jump(b"\x0f\x85","unlock")
    if observability:c.emit(b"\xff\x05"+u32(obs+4))
    # Single colour-only operation, no background fill and no depth/stencil.
    c.emit(b"\x6a\x00\x6a\x00\x68"+u32(COMPACT_COLOR if compact_profile(x,y,scale) else COLOR)+b"\x68"+u32(flags)+b"\x68"+u32(state+h)+b"\xff\x35"+addr(COUNT))
    c.emit(b"\xe8"+_rel32(cave+len(c.data),clear))
    if observability:c.emit(b"\xff\x05"+u32(obs+8))
    if live_default is not None:c.label("live_heartbeat")
    if heartbeat:emit_heartbeat(c,cave,clear,qpc,state,x,y,scale,flags,mode,metrics_va)
    if gate_va is not None or live_default is not None:c.label("unlock")
    if preserve_fp:c.emit(b"\xdd\x24\x24\x83\xc4\x6c") # FRSTOR, balance stack
    mov(LOCK,0)
    c.label("done");c.emit(b"\x61\x9d\xe9")
    c.emit(_rel32(cave+len(c.data)-1,target))
    c.label("append")
    c.emit(b"\x0f\xb6\x0e\x46\x01\x0d"+addr(COUNT))
    c.label("rect")
    for add in (b"\x01\xd8",b"\x01\xd0",b"\x01\xd8",b"\x01\xd0"):
        c.emit(b"\x0f\xb6\x06\x46"+add+b"\xab")
    c.emit(b"\x49");c.jump(b"\x0f\x85","rect")
    c.emit(b"\xc3")
    instructions=len(c.data);result=bytearray(c.finish())
    for off in tables:struct.pack_into("<I",result,off,cave+len(result))
    for digit in range(11):
        rects=compact_digit_rects(digit) if compact_profile(x,y,scale) else glyph_rects(digit,0,0,scale)
        result.extend(bytes([len(rects)])+b"".join(bytes(r) for r in rects)+bytes((7-len(rects))*4))
    for off,rects in label_tables:
        struct.pack_into("<I",result,off,cave+len(result))
        result.extend(b"".join(struct.pack("<4i",*r) for r in rects))
    check_budget(mode,len(result),len(initial_state(x,y,scale,mode,heartbeat=heartbeat,observability=observability,live_default=live_default)))
    return bytes(result),instructions

def named_clear(res):
    # Ordinary Clear or a positively stack-shaped optimized variant only.
    from .overlay_hooks import clear_candidates
    from .ltcg_overlay_adapter import clear
    exact=clear(res.xbe)
    if exact is not None:return exact
    candidates=clear_candidates(res)
    if len(candidates)!=1:raise PatchError("Requires one named conventional Clear function with consistent RET 24")
    return candidates[0]

def imports(x):
    from .sdk_profile import overlay_slots
    return overlay_slots(x)

def identity(x,res,*,multiple=False):
    if res.xbe.sha256()!=x.sha256():raise PatchError("Scan the exact executable first")
    from .graphics_contracts import inventory,drawing_blockers
    blockers=drawing_blockers(inventory(res))
    if blockers:raise PatchError("; ".join(blockers))
    from .overlay_hooks import presentation_group
    group=presentation_group(x,res,multiple=multiple)
    call,old,target=group[0];clear=named_clear(res)
    if clear==target:raise PatchError("Unsupported presentation hook")
    return call,old,target,clear,imports(x)

def framebuffer_estimate(x,res,width,height):
    """Nominal linked front/back/automatic depth footprint, not live GPU usage."""
    import math
    from .display_compatibility import COLOR,DEPTH,AA
    from .budget import video_bytes
    from .research_patch import _checked_immediate
    matches=[]
    for f in res.findings:
        if f.category!="resolution_setup" or not f.data.get("linked"):continue
        sites=f.data.get("sites",());fields=f.data.get("fields") or {}
        values={}
        for role in ("width","height","BackBufferFormat","BackBufferCount","MultiSampleType","EnableAutoDepthStencil","AutoDepthStencilFormat"):
            rows=[s for s in sites if s.get("role")==role]
            if len(rows)!=1 or not _checked_immediate(x,rows[0]):continue
            v=rows[0]["imm"]
            if role in ("width","height") or fields.get(role)==v:values[role]=v
        if (values.get("width"),values.get("height"))!=(width,height):continue
        fmt=values.get("BackBufferFormat");count=values.get("BackBufferCount");aa=values.get("MultiSampleType");enabled=values.get("EnableAutoDepthStencil")
        depth=values.get("AutoDepthStencilFormat")
        if fmt not in COLOR or count not in (1,2,3) or aa not in AA or enabled not in (0,1) or enabled and depth not in DEPTH:continue
        sx,sy=AA[aa]
        n=math.ceil(sum(video_bytes(width,height,COLOR[fmt],count,DEPTH[depth] if enabled else 0,sx*sy).values())/1048576)
        if 0<=n<=999:matches.append(n)
    return matches[0] if len(matches)==1 else None

def allocator_candidate(x,res):
    from .allocation_inventory import inventory
    from .allocation_probe import import_at
    leads,limited=inventory(x,res)
    if limited:return None
    for v in leads[:32]:
        if v.context not in ("surface_link","graphics_context"):continue
        try:
            old,slot,ordinal=import_at(x,res,v.call)
            sec=x.section_of_va(v.call);thunk=x.section_of_va(slot)
            if sec and thunk and sec.flags&2 and thunk.flags&2 and not any(v.call<r<v.call+6 for r in res.xrefs):
                return v.call,slot,ordinal,old
        except PatchError:continue
    return None

def recipes(x,res,call,cave,state,clear,origin_x,origin_y,scale,flags,width,height,*,mode="basic",heartbeat=False,observability=False,gate_va=None,metrics_va=None,live_default=None,draw_after=0):
    site,old,target,callee,slots=identity(x,res,multiple=observability)
    from .overlay_hooks import presentation_group
    group=presentation_group(x,res,multiple=observability)
    if call!=site or clear!=callee:raise PatchError("Selected hook or Clear differs from recognized identity")
    if min(origin_x,origin_y)<0 or origin_x+STRIP_WIDTH*scale>width or origin_y+strip_height(mode)*scale>height or state%4:raise PatchError("Overlay exceeds verified target or storage is unaligned")
    allocator=allocator_candidate(x,res) if mode=="advanced" else None
    from .ltcg_overlay_adapter import matches
    payload,_=blob(cave,target,clear,*slots,state,origin_x,origin_y,scale,flags,mode=mode,observe_alloc=allocator is not None,heartbeat=heartbeat,observability=observability,gate_va=gate_va,metrics_va=metrics_va,live_default=live_default,preserve_fp=matches(x),draw_after=draw_after)
    extra=[]
    if allocator:
        from .allocation_probe import blob as alloc_blob
        ac,slot,ordinal,old_alloc=allocator;wrapper=cave+len(payload)
        payload+=alloc_blob(wrapper,slot,state+OBS,ordinal)
        extra=[("alloc-hook",ac,old_alloc,b"\xe8"+_rel32(ac,wrapper)+b"\x90")]
    data=initial_state(origin_x,origin_y,scale,mode,fb_est=framebuffer_estimate(x,res,width,height) if mode=="advanced" else None,heartbeat=heartbeat,observability=observability,live_default=live_default)
    check_budget(mode,len(payload),len(data))
    pad=storage_check(x,res,cave,len(payload),exec=True);before=storage_check(x,res,state,len(data),write=True)
    spans=[(call,5),(cave,len(payload)),(state,len(data)),*[(v,4) for v in slots if v is not None],(target,16),(clear,16)]
    spans.extend((a,5) for a,_,_ in group[1:])
    if allocator:spans.extend([(allocator[0],6),(allocator[1],4)])
    if gate_va is not None:
        g=x.section_of_va(gate_va-48);n=56 if metrics_va is not None else 52
        if not g or g.executable or not g.writable or x.section_of_va(gate_va)!=g or x.read_va(gate_va-48,n)!=bytes(n):raise PatchError("Startup gate storage differs")
        spans.append((gate_va-48,n))
    for i,(va,n) in enumerate(spans):
        sec=x.section_of_va(va)
        if not sec or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size) or (i==2 and sec.executable):raise PatchError("Requires disjoint preloaded code and writable data")
        if any(va<b+m and b<va+n for b,m in spans[:i]):raise PatchError("Overlay spans overlap")
    key=f"compact-overlay-{call:x}" if mode=="basic" else f"advanced-overlay-{call:x}"
    members=[("state",state,before,data),("code",cave,pad,payload),("hook",call,old,b"\xe8"+_rel32(call,cave))]+[(f"present-{a:x}-hook",a,b,b"\xe8"+_rel32(a,cave)) for a,b,_ in group[1:]]+extra
    return [Recipe(key+"-"+name,"Optional compact FPS and free RAM diagnostics",va,a,b,category="diagnostics",group=key,depends_on=[key+"-"+other for other,*_ in members if other!=name]) for name,va,a,b in members]

class PaddingUnavailable(PatchError):
    """No verified local placement; only this failure permits expansion."""


def placement_spec(x,res,origin_x=16,origin_y=16,scale=2,*,mode="basic",heartbeat=False,observability=False,live_default=None,draw_after=0):
    call,_,target,clear,slots=identity(x,res,multiple=observability)
    from .overlay_hooks import presentation_group
    group=presentation_group(x,res,multiple=observability)
    allocator=allocator_candidate(x,res) if mode=="advanced" else None
    from .ltcg_overlay_adapter import matches
    n=len(blob(call,target,clear,*slots,call,origin_x,origin_y,scale,mode=mode,observe_alloc=allocator is not None,heartbeat=heartbeat,observability=observability,live_default=live_default,preserve_fp=matches(x),draw_after=draw_after)[0]);size=len(initial_state(origin_x,origin_y,scale,mode,heartbeat=heartbeat,observability=observability,live_default=live_default))
    avoid=[(a,a+5) for a,_,_ in group]+[(v,v+4) for v in slots if v is not None]
    if allocator:
        from .allocation_probe import blob as alloc_blob
        n+=len(alloc_blob(call,allocator[1],call,allocator[2]))
        avoid.extend([(allocator[0],allocator[0]+6),(allocator[1],allocator[1]+4)])
    avoid.extend([(target,target+16),(clear,clear+16)])
    check_budget(mode,n,size)
    return (call,target,clear,slots,allocator),n,size,avoid


def suggest(x,res,origin_x=16,origin_y=16,scale=2,width=640,height=480,*,mode="basic",heartbeat=False,observability=False,live_default=None,draw_after=0):
    (call,target,clear,slots,allocator),n,size,avoid=placement_spec(x,res,origin_x,origin_y,scale,mode=mode,heartbeat=heartbeat,observability=observability,live_default=live_default,draw_after=draw_after)
    from .workspace_reuse import reservation,describe
    pair=reservation(x)
    if pair:
        a,b=pair
        if n>a.raw_size or size>b.raw_size:raise PatchError("Existing workspace capacity insufficient for overlay code/state")
        recs=recipes(x,res,call,a.vaddr,b.vaddr,clear,origin_x,origin_y,scale,COLOR_FLAGS,width,height,mode=mode,heartbeat=heartbeat,observability=observability,live_default=live_default,draw_after=draw_after)
        return (call,a.vaddr,b.vaddr,clear),recs,{"code_bytes":n,"state_bytes":size,"clear_calls_per_present":2 if heartbeat else 1,
            **({"presentation_hook_count":sum(r.id.endswith("-hook") and not r.id.endswith("-alloc-hook") for r in recs)} if observability else {}),
            **({"heartbeat_mailbox_va":b.vaddr+heartbeat_offset(origin_x,origin_y,scale,mode)} if heartbeat else {}),
            "tracked_allocation_sites":int(allocator is not None),"framebuffer_estimate_mib":framebuffer_estimate(x,res,width,height) if mode=="advanced" else None,
            "existing_workspace":describe(x,pair)}
    idx=PlacementIndex(res)
    code_candidates=idx.find(n,executable=True,exclude=avoid,limit=12);data_count=0;rejected=[]
    for cave in code_candidates:
        states=idx.find(size,writable=True,exclude=avoid+[(cave,cave+n)],limit=12);data_count+=len(states)
        for state in states:
            try:
                recs=recipes(x,res,call,cave,state,clear,origin_x,origin_y,scale,COLOR_FLAGS,width,height,mode=mode,heartbeat=heartbeat,observability=observability,live_default=live_default,draw_after=draw_after)
                return (call,cave,state,clear),recs,{"code_bytes":n,"state_bytes":size,"clear_calls_per_present":2 if heartbeat else 1,
                    **({"presentation_hook_count":sum(r.id.endswith("-hook") and not r.id.endswith("-alloc-hook") for r in recs)} if observability else {}),**({"heartbeat_mailbox_va":state+heartbeat_offset(origin_x,origin_y,scale,mode)} if heartbeat else {}),"tracked_allocation_sites":int(allocator is not None),"framebuffer_estimate_mib":framebuffer_estimate(x,res,width,height) if mode=="advanced" else None}
            except (PatchError,ValueError) as exc:
                if str(exc) not in rejected and len(rejected)<6:rejected.append(str(exc))
    if rejected:raise PatchError("Candidate placement validation failed: "+"; ".join(rejected))
    raise PaddingUnavailable(f"Insufficient verified preloaded code or data padding (need {n} code and {size} data bytes; found {len(code_candidates)} code and {data_count} compatible data candidates). Expanded storage requires a separate loader control first.")
