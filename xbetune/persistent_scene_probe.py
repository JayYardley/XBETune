"""Bounded reviewed scene resource reuse across presentation entries.

Three target bind/restore round trips on one allocation, no draw or HD
mode change. Known device lifecycle boundaries invalidate retained refs.
No automatic reallocation, and no release after a known invalidation.
"""
import struct
from . import direct_scene_binding as B
from .runtime_graphics import Code,u32,_rel32,checked_session
from .patch import Recipe,PatchError
from .engine_experiments import direct_target,stack_abi,storage_check
from .engine_discovery import PlacementIndex
from .frame_lifecycle import inventory,NAMES

LIMIT=3
MAX_BOUNDARIES=12
LOCK,PHASE,FAULT,ATTEMPTS,SUCCESSES,BATCHES,OWNED,RELEASED,TEX,VIEW,DEPTH_PTR,HR,BOUNDARIES=range(124,176,4)
SIZE=176
# phase: 0 untouched, 1 retained, 2 completed, 3 stopped and cleaned,
# 4 quarantined. FAULT=1 lifecycle boundary, 2 overlap, 4 uncertain output.
def blob(cave,target,state,apis,cfg,argc):
    from .direct_scene_probe import SD,COLOR_MAP,DEPTH_MAP,APIS
    w,h=cfg["dimensions"];color=cfg["color_format"];depth=cfg["depth_format"]
    required=set(APIS)|set(B.APIS)
    if depth is None:required.remove("depth")
    if (tuple(cfg["dimensions"]) not in SD or color not in COLOR_MAP.values()
        or depth not in (None,*DEPTH_MAP.values()) or argc not in (1,4)
        or state%4 or set(apis)!=required):raise PatchError("Invalid reuse configuration")
    c=Code(cave)
    def a(k):return u32(state+k)
    def put(k,v):c.emit(b"\xc7\x05"+a(k)+u32(v))
    def cmp(k,v):c.emit(b"\x81\x3d"+a(k)+u32(v))
    def load(k):c.emit(b"\xa1"+a(k))
    def store(k):c.emit(b"\xa3"+a(k))
    def push(v):c.emit(b"\x68"+u32(v))
    def pushmem(k):c.emit(b"\xff\x35"+a(k))
    def call(k):c.emit(b"\xe8"+_rel32(c.va+len(c.data),apis[k]))
    def je(k):c.jump(b"\x0f\x84",k)
    def jne(k):c.jump(b"\x0f\x85",k)
    def jump(k):c.jump(b"\xe9",k)
    def inc(k):c.emit(b"\xff\x05"+a(k))
    def fault(v):c.emit(b"\xf0\x83\x0d"+a(FAULT)+bytes([v]))
    def nonnull(k,label):
        load(k);c.emit(b"\x85\xc0");je(label)
    c.emit(b"\x9c\x60")
    for i in range(argc):
        c.emit(b"\x83\x7c\x24"+bytes([40+4*i])+b"\x00");jne("done")
    c.emit(b"\xb8\x01\x00\x00\x00\x87\x05"+a(LOCK)+b"\x85\xc0");jne("contention")
    cmp(PHASE,1);c.jump(b"\x0f\x87","unlock")
    cmp(FAULT,0);jne("invalidate")
    # Preserve original CPU state across all borrowed APIs.
    c.emit(b"\x89\xe5\x83\xe4\xf0\x81\xec\x00\x02\x00\x00\x0f\xae\x04\x24\xfc")
    inc(ATTEMPTS)
    cmp(PHASE,1);je("round")
    inc(BATCHES)
    for v in (state+TEX,0,color,1,1,h,w):push(v)
    call("texture");store(HR);c.emit(b"\x85\xc0");c.jump(b"\x0f\x88","texture_failed")
    nonnull(TEX,"stop");put(OWNED,1)
    cmp(FAULT,0);jne("quarantine")
    push(0);pushmem(TEX);call("view");store(VIEW)
    c.emit(b"\x85\xc0");je("stop")
    c.emit(b"\x3b\x05"+a(TEX));je("ambiguous")
    put(OWNED,3)
    if depth is not None:
        cmp(FAULT,0);jne("quarantine")
        for v in (state+DEPTH_PTR,depth,h,w):push(v)
        call("depth");store(HR);c.emit(b"\x85\xc0");c.jump(b"\x0f\x88","depth_failed")
        nonnull(DEPTH_PTR,"stop")
        for k in (TEX,VIEW):
            c.emit(b"\x3b\x05"+a(k));je("ambiguous")
        put(OWNED,7)
    c.label("round")
    cmp(FAULT,0);jne("quarantine")
    # Reset only transient round-trip observations; private handles persist.
    for k in range(B.ROUND,B.SIZE,4):put(k,0)
    B.emit(c,state,apis,cfg,VIEW,DEPTH_PTR,TEX)
    cmp(B.ROUND,4);je("quarantine")
    cmp(FAULT,0);jne("quarantine")
    cmp(B.ROUND,3);jne("stop")
    inc(SUCCESSES)
    cmp(SUCCESSES,LIMIT);je("complete")
    put(PHASE,1);jump("leave")
    c.label("texture_failed");load(TEX);c.emit(b"\x85\xc0");jne("ambiguous");jump("stop")
    if depth is not None:
        c.label("depth_failed");load(DEPTH_PTR);c.emit(b"\x85\xc0");jne("ambiguous");jump("stop")
    c.label("ambiguous");fault(4);jump("quarantine")
    c.label("complete");put(PHASE,2);jump("cleanup")
    c.label("stop");put(PHASE,3)
    c.label("cleanup")
    cmp(FAULT,0);jne("quarantine")
    for bit,k in ((4,DEPTH_PTR),(2,VIEW),(1,TEX)):
        if bit==4 and depth is None:continue
        c.emit(b"\xf7\x05"+a(OWNED)+u32(bit));je("skip"+str(bit))
        cmp(FAULT,0);jne("quarantine")
        pushmem(k);call("release");c.emit(b"\x83\x0d"+a(RELEASED)+bytes([bit]))
        c.label("skip"+str(bit))
    jump("erase")
    c.label("quarantine");put(PHASE,4)
    c.label("erase")
    for k in (TEX,VIEW,DEPTH_PTR):put(k,0)
    c.label("leave");c.emit(b"\x0f\xae\x0c\x24\x89\xec");jump("unlock")
    c.label("invalidate")
    put(PHASE,4)
    for k in (TEX,VIEW,DEPTH_PTR):put(k,0)
    c.label("unlock");put(LOCK,0);jump("done")
    c.label("contention");fault(2)
    c.label("done");c.emit(b"\x61\x9d")
    c.emit(b"\xe9"+_rel32(c.va+len(c.data),target))
    return c.finish()

def boundary_blob(cave,target,state):
    # Boundary entries before the first attempt and after a completed
    # transaction are harmless. While held/in flight, invalidate future use.
    c=Code(cave)
    c.emit(b"\x9c\x60")
    c.emit(b"\x83\x3d"+u32(state+PHASE)+b"\x02");c.jump(b"\x0f\x83","end")
    c.emit(b"\x83\x3d"+u32(state+LOCK)+b"\x00");c.jump(b"\x0f\x85","invalidate")
    c.emit(b"\x83\x3d"+u32(state+PHASE)+b"\x01");c.jump(b"\x0f\x85","end")
    c.label("invalidate")
    c.emit(b"\xf0\x83\x0d"+u32(state+FAULT)+b"\x01")
    c.emit(b"\xc7\x05"+u32(state+BOUNDARIES)+u32(1))
    c.label("end");c.emit(b"\x61\x9d")
    c.emit(b"\xe9"+_rel32(c.va+len(c.data),target))
    return c.finish()

def identities(x,res):
    from .direct_scene_probe import targets
    cfg,call,target,apis,argc=targets(x,res,binding=True)
    inv=inventory(x,res)
    if inv["truncated"]:raise PatchError("Lifecycle inventory truncated")
    rows=sorted([[r["call_va"],r["target_va"],r["api"]] for r in inv["calls"] if r["role"] in ("initialize","reset","release")])
    if not 1<=len(rows)<=MAX_BOUNDARIES or inv["counts"]["initialize"]!=1:
        raise PatchError("Require one known initialization and bounded lifecycle sites")
    for a,t,name in rows:
        if direct_target(x,res,a)[1]!=t or any(a<i<a+5 for i in set(res.xrefs)|set(res.branch_destinations)):
            raise PatchError("Ambiguous boundary CALL")
        stack_abi(res,t,4*NAMES[name][1])
    return cfg,call,target,apis,argc,rows

def payloads(cave,state,cfg,call,target,apis,argc,rows):
    if (not isinstance(rows,list) or not 1<=len(rows)<=MAX_BOUNDARIES
        or any(not isinstance(r,list) or len(r)!=3 or any(type(v)!=int or not 0x10000<=v<0x80000000 for v in r[:2])
               or r[2] not in NAMES or NAMES[r[2]][0] not in ("initialize","reset","release") for r in rows)
        or rows!=sorted(rows) or len({r[0] for r in rows})!=len(rows)
        or sum(NAMES[r[2]][0]=="initialize" for r in rows)!=1):
        raise PatchError("Invalid reuse boundary identities")
    code=bytearray(blob(cave,target,state,apis,cfg,argc))
    hooks=[(call,b"\xe8"+_rel32(call,cave))]
    for a,t,_ in rows:
        va=cave+len(code);code.extend(boundary_blob(va,t,state));hooks.append((a,b"\xe8"+_rel32(a,va)))
    return bytes(code),hooks

def summarize(raw,cfg):
    if len(raw)!=SIZE:raise PatchError("Invalid reuse state length")
    lock,phase,fault,attempts,successes,batches,owned,released,tex,view,depth,hr,boundaries=struct.unpack_from("<13I",raw,LOCK)
    expected=7 if cfg["depth_format"] is not None else 3
    if (lock or phase not in range(5) or fault&~7 or not 0<=successes<=attempts<=LIMIT
        or batches not in (0,1) or owned not in (0,1,3,7) or owned&~expected or released&~owned
        or boundaries not in (0,1) or (boundaries and not fault&1)
        or (phase==0 and any((attempts,successes,batches,owned,released,tex,view,depth)))
        or (phase==1 and (not 1<=successes==attempts<LIMIT or batches!=1 or owned!=expected or released or not tex or not view or bool(depth)!=bool(expected&4)))
        or (phase in (2,3) and (not batches or owned!=released or any((tex,view,depth))))
        or (phase==2 and successes!=LIMIT) or (phase==3 and successes==LIMIT)
        or (phase==4 and any((tex,view,depth)))):
        raise PatchError("Busy or inconsistent resource reuse observation")
    return {"mode":"persistent_scene_reuse","status":("not_reached","retained","completed","stopped","quarantined")[phase],
            "eligible_presentation_attempts":attempts,"matched_binding_restore_roundtrips":successes,
            "allocation_batches":batches,"release_calls_returned":released.bit_count(),"fault_flags":fault,
            "known_boundary_invalidated":bool(boundaries),"resources_retained":phase in (1,4),
            "restart_recommended":bool(fault) or phase in (1,4),
            "reuse_verified_by_selected_readback":phase==2 and not fault,
            "completed_frames_verified":False,"device_identity_verified":False,
            "all_graphics_state_restored_verified":False,"hd_output_verified":False}
