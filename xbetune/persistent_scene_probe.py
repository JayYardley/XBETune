"""Bounded reviewed scene resource reuse across presentation entries.

Three target bind/restore round trips on one allocation, no draw or HD
mode change. Known device lifecycle boundaries invalidate retained refs.
No automatic reallocation, and no release after a known invalidation.
"""
import struct
from . import direct_scene_binding as B,direct_scene_draw as G,frame_color_copy as F,hd_region_composite as H
from .runtime_graphics import Code,u32,_rel32,checked_session
from .patch import Recipe,PatchError
from .engine_experiments import direct_target,stack_abi,storage_check
from .engine_discovery import PlacementIndex
from .frame_lifecycle import inventory,NAMES

LIMIT=3
MAX_BOUNDARIES=12
LOCK,PHASE,FAULT,ATTEMPTS,SUCCESSES,BATCHES,OWNED,RELEASED,TEX,VIEW,DEPTH_PTR,HR,BOUNDARIES,BOUNDARY_ACTIVE=range(124,180,4)
SIZE=180
DEST=180
DRAW_BASE=184
DRAW_SIZE=DRAW_BASE+G.SIZE
CAPTURE_COUNT=DRAW_SIZE
CONTEXT_MISMATCH=DRAW_SIZE+4
CAPTURE_SIZE=DRAW_SIZE+8
COPY_BASE=DRAW_SIZE
COPY_SIZE=COPY_BASE+F.SIZE
HD_BASE=COPY_SIZE
HD_SIZE=HD_BASE+H.SIZE

GENERATION,COMPLETED_GENERATIONS,RESET_REARMS,PENDING_REARM=range(SIZE,SIZE+16,4)
GENERATION_SIZE=SIZE+16
def recreation(cfg):
    if "generation_reuse" in cfg:
        if cfg["generation_reuse"] is not True or any(cfg.get(k) for k in ("reuse_draw","capture_game_draw","copy_game_frame","hd_region")):
            raise PatchError("Generation recreation requires binding-only mode")
        return True
    return False

def storage_size(cfg):
    if recreation(cfg):return GENERATION_SIZE
    return HD_SIZE if cfg.get("hd_region") is True else COPY_SIZE if cfg.get("copy_game_frame") is True else CAPTURE_SIZE if cfg.get("capture_game_draw") is True else DRAW_SIZE if cfg.get("reuse_draw") is True else SIZE
# phase: 0 untouched, 1 retained, 2 completed, 3 stopped and cleaned,
# 4 quarantined. FAULT=1 lifecycle boundary, 2 overlap, 4 uncertain output.
def blob(cave,target,state,apis,cfg,argc):
    from .direct_scene_probe import SD,COLOR_MAP,DEPTH_MAP,APIS
    rearm=recreation(cfg)
    w,h=cfg["dimensions"];color=cfg["color_format"];depth=cfg["depth_format"]
    draw=cfg.get("reuse_draw") is True
    capture=cfg.get("capture_game_draw") is True
    copy=cfg.get("copy_game_frame") is True
    required=set(APIS)|set(G.APIS if draw else B.APIS)
    hd=cfg.get("hd_region") is True
    if hd and (not copy or tuple(cfg["dimensions"])!=H.SD or depth is not None):raise PatchError("Invalid HD region configuration")
    if copy:
        if not draw or capture:raise PatchError("Conflicting frame copy mode")
        required.update(F.APIS)
    if capture:
        required.add("backbuffer")
        if not draw or depth is not None or argc!=4 or target!=apis.get("draw"):raise PatchError("Game draw replay requires depthless reviewed DrawVerticesUP")
    if depth is None and not draw:required.remove("depth")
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
    if capture:
        # Only bounded triangle list/strip and ordinary aligned vertex arguments.
        # The wrapper never dereferences game vertex memory.
        c.emit(b"\x83\x7c\x24\x28\x05");je("primitive_ok")
        c.emit(b"\x83\x7c\x24\x28\x06");jne("done")
        c.label("primitive_ok")
        for off,lo,hi in ((44,3,4096),(48,0x10000,0x7fefffff),(52,12,256)):
            c.emit(b"\x81\x7c\x24"+bytes([off])+u32(lo));c.jump(b"\x0f\x82","done")
            c.emit(b"\x81\x7c\x24"+bytes([off])+u32(hi));c.jump(b"\x0f\x87","done")
        c.emit(b"\xf6\x44\x24\x30\x03");jne("done")
        c.emit(b"\xf6\x44\x24\x34\x03");jne("done")
    else:
        for i in range(argc):
            c.emit(b"\x83\x7c\x24"+bytes([40+4*i])+b"\x00");jne("done")
    c.emit(b"\xb8\x01\x00\x00\x00\x87\x05"+a(LOCK)+b"\x85\xc0");jne("contention")
    cmp(PHASE,1);c.jump(b"\x0f\x87","unlock")
    cmp(BOUNDARY_ACTIVE,0);je("boundary_clear")
    fault(1);put(BOUNDARIES,1)
    c.label("boundary_clear");cmp(FAULT,0);jne("invalidate")
    if rearm:
        cmp(GENERATION,0);jne("generation_ready")
        fault(1);put(BOUNDARIES,1);jump("invalidate")
        c.label("generation_ready")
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
    if draw:
        for k in range(DRAW_BASE,DRAW_SIZE,4):put(k,0)
        def replay():
            # EBP points at saved original register frame; borrowed stdcall
            # APIs must preserve it. Push original draw arguments verbatim.
            for off in (52,48,44,40):c.emit(b"\xff\x75"+bytes([off]))
            call("draw");inc(CAPTURE_COUNT)
        if capture:
            # Confirm the active original color target is the current backbuffer,
            # before any private target is bound. Getter refs are independently owned.
            push(0);call("backbuffer");c.emit(b"\x89\xc6")
            call("get_target");c.emit(b"\x89\xc7\x31\xdb\x85\xf6");je("capture_release")
            c.emit(b"\x39\xfe");jne("capture_release")
            c.emit(b"\xbb\x01\x00\x00\x00")
            c.label("capture_release")
            c.emit(b"\x85\xff");je("capture_no_target_ref")
            c.emit(b"\x57");call("release")
            c.label("capture_no_target_ref");c.emit(b"\x85\xf6");je("capture_no_bb_ref")
            c.emit(b"\x56");call("release")
            c.label("capture_no_bb_ref");c.emit(b"\x85\xdb");jne("capture_context_ok")
            put(CONTEXT_MISMATCH,1);jump("stop")
            c.label("capture_context_ok");cmp(FAULT,0);jne("quarantine")
        if copy:
            F.emit(c,state+COPY_BASE,apis,cfg,state+VIEW,state+TEX,state+DEPTH_PTR,region=state+HD_BASE+H.RECT if hd else None,viewport=state+HD_BASE+H.INPUT_VIEWPORT if hd else None)
            cmp(COPY_BASE+F.STATUS,3);je("quarantine")
            cmp(COPY_BASE+F.STATUS,5);je("quarantine")
            cmp(FAULT,0);jne("quarantine")
            cmp(COPY_BASE+F.STATUS,4);jne("stop")
        G.emit(c,state+DRAW_BASE,apis,cfg,TEX-DRAW_BASE,VIEW-DRAW_BASE,DEPTH_PTR-DRAW_BASE,retained_dest=DEST-DRAW_BASE,source_draw=replay if capture else None,source_ready=copy)
        # Destination ownership is retained in the outer state, not the per-call scratch.
        cmp(DEST,0);je("no_dest_owned")
        c.emit(b"\x83\x0d"+a(OWNED)+b"\x08")
        c.label("no_dest_owned")
        cmp(DRAW_BASE+G.QUARANTINE,0);jne("quarantine")
        for status in (3,12):
            cmp(DRAW_BASE+G.STATUS,status);je("ambiguous")
        cmp(FAULT,0);jne("quarantine")
        cmp(DRAW_BASE+G.STATUS,8);jne("stop")
        if hd:
            H.emit(c,state+HD_BASE,apis,cfg,state+DEST)
            for status in (3,4):cmp(HD_BASE+H.STATUS,status);je("quarantine")
            cmp(FAULT,0);jne("quarantine")
            cmp(HD_BASE+H.STATUS,5);jne("stop")
    else:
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
    c.label("complete");c.emit(b"\xbe"+u32(2));jump("cleanup")
    c.label("stop");c.emit(b"\xbe"+u32(3))
    c.label("cleanup")
    cmp(FAULT,0);jne("quarantine")
    for bit,k in ((8,DEST),(4,DEPTH_PTR),(2,VIEW),(1,TEX)):
        if (bit==8 and not draw) or (bit==4 and depth is None):continue
        c.emit(b"\xf7\x05"+a(OWNED)+u32(bit));je("skip"+str(bit))
        cmp(FAULT,0);jne("quarantine")
        pushmem(k);call("release");c.emit(b"\x83\x0d"+a(RELEASED)+bytes([bit]))
        c.label("skip"+str(bit))
    cmp(FAULT,0);jne("quarantine")
    c.emit(b"\x89\x35"+a(PHASE))
    if rearm:
        cmp(PHASE,2);jne("erase");inc(COMPLETED_GENERATIONS)
    jump("erase")
    c.label("quarantine");put(PHASE,4)
    c.label("erase")
    for k in (TEX,VIEW,DEPTH_PTR)+((DEST,) if draw else ()):put(k,0)
    c.label("leave");c.emit(b"\x0f\xae\x0c\x24\x89\xec");jump("unlock")
    c.label("invalidate")
    put(PHASE,4)
    for k in (TEX,VIEW,DEPTH_PTR)+((DEST,) if draw else ()):put(k,0)
    c.label("unlock");put(LOCK,0);jump("done")
    c.label("contention");fault(2)
    c.label("done");c.emit(b"\x61\x9d")
    c.emit(b"\xe9"+_rel32(c.va+len(c.data),target))
    return c.finish()

def boundary_blob(cave,target,state,argc):
    # Count in-flight selected device transitions as well as entry. Copy
    # stdcall arguments, preserve result/flags, never block original call.
    if argc not in (0,1,6):raise PatchError("Unsupported lifecycle ABI")
    c=Code(cave)
    c.emit(b"\x9c\x60\xf0\xff\x05"+u32(state+BOUNDARY_ACTIVE))
    c.emit(b"\x83\x3d"+u32(state+PHASE)+b"\x02");c.jump(b"\x0f\x83","end")
    c.emit(b"\x83\x3d"+u32(state+LOCK)+b"\x00");c.jump(b"\x0f\x85","invalidate")
    c.emit(b"\x83\x3d"+u32(state+PHASE)+b"\x01");c.jump(b"\x0f\x85","end")
    c.label("invalidate")
    c.emit(b"\xf0\x83\x0d"+u32(state+FAULT)+b"\x01")
    c.emit(b"\xc7\x05"+u32(state+BOUNDARIES)+u32(1))
    c.label("end");c.emit(b"\x61\x9d")
    c.emit((b"\xff\x74\x24"+bytes([argc*4]))*argc)
    c.emit(b"\xe8"+_rel32(c.va+len(c.data),target))
    c.emit(b"\x9c\xf0\xff\x0d"+u32(state+BOUNDARY_ACTIVE)+b"\x9d")
    c.emit(b"\xc2"+struct.pack("<H",argc*4) if argc else b"\xc3")
    return c.finish()

def generation_boundary_blob(cave,target,state,api):
    """Rearm once, only after exact-zero original Reset and clean completion.

    The entry contract is intentionally conservative: no calls into the game
    other than the original boundary; no retained handle is ever revived.
    """
    if api not in NAMES or NAMES[api][0] not in ("initialize","reset","release") or state%4:
        raise PatchError("Unsupported recreation boundary")
    role,argc=NAMES[api]
    c=Code(cave)
    def a(k):return u32(state+k)
    def cmp(k,n):c.emit(b"\x81\x3d"+a(k)+u32(n))
    def put(k,n):c.emit(b"\xc7\x05"+a(k)+u32(n))
    def j(op,k):c.jump(bytes.fromhex(op),k)
    def go(k):j("e9",k)
    def invalid():
        c.emit(b"\xf0\x83\x0d"+a(FAULT)+b"\x01")
        put(BOUNDARIES,1);put(PENDING_REARM,0)
    c.emit(b"\x9c\x60\xb8\x01\x00\x00\x00\xf0\x0f\xc1\x05"+a(BOUNDARY_ACTIVE)+b"\x85\xc0")
    j("0f85","invalid_entry")
    cmp(LOCK,0);j("0f85","invalid_entry")
    cmp(FAULT,0);j("0f85","invalid_entry")
    if role=="initialize":
        for k in (GENERATION,COMPLETED_GENERATIONS,PHASE,ATTEMPTS,OWNED,RELEASED):
            cmp(k,0);j("0f85","invalid_entry")
        put(PENDING_REARM,1);go("invoke")
    elif role=="reset":
        for k,n in ((GENERATION,1),(COMPLETED_GENERATIONS,1),(RESET_REARMS,0),(PHASE,2),(ATTEMPTS,LIMIT),(SUCCESSES,LIMIT)):
            cmp(k,n);j("0f85","invalid_entry")
        c.emit(b"\xa1"+a(OWNED)+b"\x3b\x05"+a(RELEASED));j("0f85","invalid_entry")
        for k in (TEX,VIEW,DEPTH_PTR):
            cmp(k,0);j("0f85","invalid_entry")
        put(PENDING_REARM,2);go("invoke")
    c.label("invalid_entry");invalid()
    c.label("invoke");c.emit(b"\x61\x9d")
    c.emit((b"\xff\x74\x24"+bytes([argc*4]))*argc)
    c.emit(b"\xe8"+_rel32(c.va+len(c.data),target))
    c.emit(b"\x9c\x60")
    if role in ("initialize","reset"):
        cmp(PENDING_REARM,1 if role=="initialize" else 2);j("0f85","end")
        cmp(BOUNDARY_ACTIVE,1);j("0f85","invalid_return")
        cmp(LOCK,0);j("0f85","invalid_return")
        cmp(FAULT,0);j("0f85","invalid_return")
        # Cxbx public Reset trampoline returns HRESULT; exact zero is the
        # reviewed success assumption. Do not infer hardware retirement.
        c.emit(b"\x83\x7c\x24\x1c\x00");j("0f85","invalid_return")
        if role=="initialize":put(GENERATION,1)
        else:
            for k in range(0,SIZE,4):
                if k not in (LOCK,BOUNDARY_ACTIVE):put(k,0)
            put(GENERATION,2);put(RESET_REARMS,1)
        put(PENDING_REARM,0);go("end")
        c.label("invalid_return");invalid()
    c.label("end");c.emit(b"\x61\x9d\x9c\xf0\xff\x0d"+a(BOUNDARY_ACTIVE)+b"\x9d")
    c.emit(b"\xc2"+struct.pack("<H",argc*4) if argc else b"\xc3")
    return c.finish()

def identities(x,res,*,draw=False,capture=False,copy=False,hd=False,generation=False):
    from .direct_scene_probe import targets
    cfg,call,target,apis,argc=targets(x,res,binding="draw" if draw else True)
    if generation:
        cfg["generation_reuse"]=True
        if draw or capture or copy or hd:raise PatchError("Recreation is binding-only")
    if copy:
        from .graphics_contracts import inventory as contracts,drawing_blockers
        blockers=drawing_blockers(contracts(res),copy=True)
        if blockers:raise PatchError("; ".join(blockers))
        from .symbols import SIGS
        if not draw or capture:raise PatchError("Conflicting frame copy mode")
        for k,(name,n) in F.APIS.items():
            sig=SIGS[name];matches=[]
            for va,s in res.symbols.items():
                if s.base!=name or s.ltcg or not s.sig or s.sig.get("conv")!="stdcall":continue
                if tuple(p["name"] for p in s.sig.get("params",()))!=tuple(p["name"] for p in sig["params"]):continue
                sec=x.section_of_va(va)
                if not sec or not sec.executable or not sec.flags&2:continue
                stack_abi(res,va,4*n);matches.append(va)
            if len(matches)!=1 or matches[0] in (*apis.values(),target):raise PatchError("Missing or ambiguous copy API: "+name)
            apis[k]=matches[0]
        cfg["copy_game_frame"]=True
    if hd:
        if not copy:raise PatchError("HD region requires full copy backend")
        cfg["hd_region"]=True;cfg["hd_mode_sites"]=H.contract(x,res,cfg)
    if capture:
        from .output_strategies import direct_backbuffer_leads
        from .texture_composite_paths import api
        if not draw or cfg["depth_format"] is not None:raise PatchError("Capture requires a depthless source setup")
        leads,truncated=direct_backbuffer_leads(x,res)
        leads=[v for v in leads if v["presentation_call_va"]==call]
        if truncated or len(leads)!=1:raise PatchError("Require unique local backbuffer bind/draw/present evidence")
        call=leads[0]["draw_call_va"];_,target=direct_target(x,res,call)
        if target!=apis["draw"] or any(call<i<call+5 for i in set(res.xrefs)|set(res.branch_destinations)):
            raise PatchError("Draw call identity differs")
        bb=[va for va in res.symbols if api(res,va)=="D3DDevice_GetBackBuffer2"]
        if len(bb)!=1 or bb[0] in apis.values():raise PatchError("Require unique conventional backbuffer getter")
        stack_abi(res,bb[0],4);apis["backbuffer"]=bb[0]
        argc=4;cfg["capture_game_draw"]=True
    if draw:cfg["reuse_draw"]=True
    inv=inventory(x,res)
    if inv["truncated"]:raise PatchError("Lifecycle inventory truncated")
    rows=sorted([[r["call_va"],r["target_va"],r["api"]] for r in inv["calls"] if r["role"] in ("initialize","reset","release")])
    if not 1<=len(rows)<=MAX_BOUNDARIES or inv["counts"]["initialize"]!=1:
        raise PatchError("Require one known initialization and bounded lifecycle sites")
    for a,t,name in rows:
        if direct_target(x,res,a)[1]!=t or any(a<i<a+5 for i in set(res.xrefs)|set(res.branch_destinations)):
            raise PatchError("Ambiguous boundary CALL")
        stack_abi(res,t,4*NAMES[name][1])
    if generation:
        from .guarded_surface_ledger import boundaries
        if rows!=boundaries(x,res) or sum(r[2]=="D3DDevice_Reset" for r in rows)!=1:
            raise PatchError("Require complete named boundaries and one recognized Reset site")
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
    for a,t,name in rows:
        va=cave+len(code);code.extend(generation_boundary_blob(va,t,state,name) if recreation(cfg) else boundary_blob(va,t,state,NAMES[name][1]));hooks.append((a,b"\xe8"+_rel32(a,va)))
    return bytes(code),hooks

def summarize(raw,cfg):
    if len(raw)!=storage_size(cfg):raise PatchError("Invalid reuse state length")
    draw=cfg.get("reuse_draw") is True
    capture=cfg.get("capture_game_draw") is True
    copy=cfg.get("copy_game_frame") is True
    dest=struct.unpack_from("<I",raw,DEST)[0] if draw else 0
    lock,phase,fault,attempts,successes,batches,owned,released,tex,view,depth,hr,boundaries,active=struct.unpack_from("<14I",raw,LOCK)
    expected=(7 if cfg["depth_format"] is not None else 3)|(8 if draw else 0)
    if (lock or active or phase not in range(5) or fault&~7 or not 0<=successes<=attempts<=LIMIT
        or batches not in (0,1) or owned not in (0,1,3,7,11,15) or owned&~expected or released&~owned
        or boundaries not in (0,1) or (boundaries and not fault&1)
        or (phase==0 and any((attempts,successes,batches,owned,released,tex,view,depth,dest)))
        or (phase==1 and (not 1<=successes==attempts<LIMIT or batches!=1 or owned!=expected or released or not tex or not view or bool(depth)!=bool(expected&4) or bool(dest)!=draw))
        or (phase in (2,3) and (not batches or owned!=released or any((tex,view,depth,dest))))
        or (phase==2 and (successes!=LIMIT or attempts!=LIMIT or owned!=expected or released!=expected)) or (phase==3 and successes==LIMIT)
        or (phase==4 and any((tex,view,depth,dest)))):
        raise PatchError("Busy or inconsistent resource reuse observation")
    if phase==1 and len({v for v in (tex,view,depth,dest) if v})!=expected.bit_count():raise PatchError("Retained scene identities overlap")
    last=None
    captured,context=struct.unpack_from("<2I",raw,CAPTURE_COUNT) if capture else (0,0)
    if capture and (not draw or not successes<=captured<=attempts or context not in (0,1) or (context and phase not in (3,4))):raise PatchError("Invalid game draw capture evidence")
    hd=cfg.get("hd_region") is True
    output=H.summarize(raw[HD_BASE:HD_SIZE],cfg) if hd else None
    if output and (not successes<=output["hd_backbuffer_copy_calls_returned"]<=attempts or (phase in (1,2) and output["hd_backbuffer_copy_status"]!=H.RESULTS[5]) or (output["hd_backbuffer_copy_status"] in (H.RESULTS[3],H.RESULTS[4]) and phase!=4)):
        raise PatchError("HD output evidence differs from lifecycle")
    copied=F.summarize(raw[COPY_BASE:COPY_SIZE],cfg) if copy else None
    if copied and (not successes<=copied["full_surface_copy_calls_returned"]<=attempts or (phase in (1,2) and copied["frame_copy_status"]!=F.RESULTS[4]) or (copied["frame_copy_status"] in (F.RESULTS[3],F.RESULTS[5]) and phase!=4)):
        raise PatchError("Copy evidence differs from lifecycle")
    if draw:
        last=G.summarize(raw[DRAW_BASE:DRAW_SIZE],{},cfg,retain_destination=True,source_ready=copy)
        if last["destination_release_deferred_to_owner"] and not owned&8:raise PatchError("Missing retained destination ownership")
        if phase in (1,2) and last["offscreen_composite_status"]!=G.RESULTS[8]:raise PatchError("Last retained draw evidence differs")
    elif successes and phase in (1,2):
        if B.summarize(raw[:B.SIZE],{},cfg)["binding_status"]!=B.RESULTS[3]:raise PatchError("Last round-trip evidence differs")
    from .resource_observations import reuse_ownership
    ownership=reuse_ownership(owned,released,phase,fault,boundaries)
    extra={}
    if recreation(cfg):
        generation,completed,rearms,pending=struct.unpack_from("<4I",raw,SIZE)
        if (generation not in (0,1,2) or rearms!=int(generation==2) or pending or completed>generation
            or completed!=(generation if phase==2 else max(0,generation-1)) or (not generation and (attempts or batches or owned or completed))):
            raise PatchError("Inconsistent recreation generation")
        extra={"generation_reuse":True,"observed_initialized_generations":generation,"completed_generation_batches":completed,
               "successful_reset_rearms":rearms,"fresh_allocation_after_reset_observed":bool(generation==2 and batches),
               "two_generation_binding_trials_completed":completed==2 and not fault,"gpu_retirement_verified":False}
    return {**extra,"resource_ownership":ownership,"mode":"hd_region_composite" if hd else "persistent_frame_copy" if copy else "persistent_game_draw" if capture else "persistent_scene_draw" if draw else "persistent_scene_reuse","status":"invalidated_pending" if phase==1 and fault else ("not_reached","retained","completed","stopped","quarantined")[phase],
            "eligible_presentation_attempts":None if capture else attempts,"eligible_game_draw_attempts":attempts if capture else None,
            "matched_binding_restore_roundtrips":successes,
            "allocation_batches":batches,"release_calls_returned":released.bit_count(),"fault_flags":fault,
            "matched_offscreen_draw_entries":successes if draw else None,
            "original_game_draw_replays_returned":captured if capture else None,
            "original_backbuffer_identity_mismatch":bool(context) if capture else None,
            "complete_game_scene_captured":False,"frame_copy":copied,"hd_region_output":output,
            "last_draw_status":last["offscreen_composite_status"] if draw else None,
            "private_destination_reused":bool(draw and successes>=2),
            "source_capture_is_selected_draw_only":capture,
            "pixels_verified":False,"gpu_completion_verified":False,
            "known_boundary_invalidated":bool(boundaries),"resources_retained":phase in (1,4),
            "restart_recommended":bool(fault) or phase in (1,4),
            "reuse_verified_by_selected_readback":phase==2 and not fault,
            "completed_frames_verified":False,"device_identity_verified":False,
            "all_graphics_state_restored_verified":False,"hd_output_verified":False}


def check_spans(x,cave,state,code,hooks,targets,cfg):
    spans=[(cave,len(code),True),(state,storage_size(cfg),False)]+[(a,5,True) for a,_ in hooks]
    if state%4:raise PatchError("Reuse storage must be aligned")
    for i,(va,n,executable) in enumerate(spans):
        sec=x.section_of_va(va)
        if (not sec or not sec.flags&2 or sec.executable!=executable or (not executable and not sec.writable)
            or va+n>sec.vaddr+min(sec.vsize,sec.raw_size)
            or any(va<b+m and b<va+n for b,m,_ in spans[:i])):
            raise PatchError("Invalid resource reuse spans")
    if recreation(cfg) and any(state<t+4 and t<state+storage_size(cfg) for t in x.kernel_imports):raise PatchError("Recreation state intersects kernel imports")
    for va in targets:
        sec=x.section_of_va(va)
        if not sec or not sec.executable or not sec.flags&2 or va+16>sec.vaddr+min(sec.vsize,sec.raw_size) or any(va<b+n and b<va+16 for b,n,_ in spans):
            raise PatchError("Reuse API entry overlaps probe or is not preloaded")

def recipes(x,res,cave,state,identity,*,reviewed=False):
    if reviewed is not True or identities(x,res,draw=identity[0].get("reuse_draw") is True,capture=identity[0].get("capture_game_draw") is True,copy=identity[0].get("copy_game_frame") is True,hd=identity[0].get("hd_region") is True,generation=recreation(identity[0]))!=identity:raise PatchError("Require reviewed exact reuse identities")
    cfg,call,target,apis,argc,rows=identity
    code,hooks=payloads(cave,state,cfg,call,target,apis,argc,rows)
    check_spans(x,cave,state,code,hooks,[target,*apis.values(),*[r[1] for r in rows]],cfg)
    pad=storage_check(x,res,cave,len(code),exec=True)
    old=storage_check(x,res,state,storage_size(cfg),write=True)
    if old!=bytes(storage_size(cfg)):raise PatchError("Reuse storage not zero")
    parts=[("code",cave,pad,code)]+[(str(i),va,x.read_va(va,5),hook) for i,(va,hook) in enumerate(hooks)]
    if cfg.get("hd_region") is True:
        H.verify(x,cfg,patched=False)
        for row in cfg["hd_mode_sites"]:
            a,n=row["insn_va"],row["insn_len"]
            if any(a<b+m and b<a+n for b,m in [(cave,len(code)),(state,storage_size(cfg)),*[(va,5) for va,_ in hooks],*[(va,16) for va in (target,*apis.values(),*[r[1] for r in rows])]]):raise PatchError("Mode instruction overlaps injected or borrowed API spans")
            if row["old"]!=row["new"]:parts.append(("mode-"+row["role"],row["imm_va"],u32(row["old"]),u32(row["new"])))
    key="persistent-scene-reuse"
    return [Recipe(key+"-"+name,"Reviewed bounded scene reuse "+name,va,old,new,category=key,group=key,
                   depends_on=[key+"-"+other for other,*_ in parts if other!=name]) for name,va,old,new in parts]

def validate(x,d):
    from .direct_scene_probe import SD,COLOR_MAP,DEPTH_MAP,COLOR,DEPTH
    cfg=d["scene_configuration"];call=d["call"];target=d["scene_target"];apis=d["scene_apis"]
    argc=d["scene_presentation_argc"];rows=d["reuse_boundaries"];cave=d["cave"];state=d["storage"]
    if (d["mode"] in ("persistent_scene_draw","persistent_game_draw","persistent_frame_copy","hd_region_composite"))!=(cfg.get("reuse_draw") is True) or (d["mode"]=="persistent_game_draw")!=(cfg.get("capture_game_draw") is True) or (d["mode"] in ("persistent_frame_copy","hd_region_composite"))!=(cfg.get("copy_game_frame") is True) or (d["mode"]=="hd_region_composite")!=(cfg.get("hd_region") is True):raise PatchError("Reuse mode differs")
    dims=tuple(cfg["dimensions"]);color=cfg["color_format"];depth=cfg["depth_format"]
    if (dims not in SD or color not in COLOR_MAP.values() or depth not in (None,*DEPTH_MAP.values())
        or cfg["nominal_pixel_bytes"]!=dims[0]*dims[1]*(COLOR[color]+(DEPTH[depth] if depth else 0))
        or any(type(v)!=int or not 0x10000<=v<0x80000000 for v in (call,target,cave,state,*apis.values()))
        or len(set(apis.values()))!=len(apis) or ((target in apis.values())!=(cfg.get("capture_game_draw") is True))):
        raise PatchError("Invalid reuse configuration identity")
    code,hooks=payloads(cave,state,cfg,call,target,apis,argc,rows)
    check_spans(x,cave,state,code,hooks,[target,*apis.values(),*[r[1] for r in rows]],cfg)
    if x.read_va(cave,len(code))!=code or x.read_va(state,storage_size(cfg))!=bytes(storage_size(cfg)) or any(x.read_va(va,5)!=h for va,h in hooks):
        raise PatchError("Reuse hook or state differs")
    if cfg.get("hd_region") is True:H.verify(x,cfg,patched=True)
    return hooks[0][1],code,hooks

def capture(read,state,cfg):
    raw=read(state,storage_size(cfg))
    if raw!=read(state,storage_size(cfg)):raise PatchError("Reuse observation changed during capture")
    return summarize(raw,cfg)

def prepare(path,out,*,reviewed=False,helper=None,draw=False,capture=False,copy=False,hd=False,generation=False,stopped=lambda:False):
    if reviewed is not True:raise PatchError("Explicit isolated reuse review required")
    import json,shutil
    from pathlib import Path
    from .xbe import Xbe
    from .analysis import Analyzer
    from . import patch_config as C,xploder_adapter as X
    from .stage_probe import descriptor
    src=Path(path);out=Path(out)
    if src.is_symlink() or not src.is_file() or src.stat().st_size>256*1024*1024 or out.exists() or src.parent.resolve() in out.resolve().parents:
        raise PatchError("Choose a new output folder outside the original game")
    original=Xbe.load(str(src));x=original;r=Analyzer(x,learn=False,cancel=stopped).run()
    identity=identities(x,r,draw=draw,capture=capture,copy=copy,hd=hd,generation=generation);cfg,call,target,apis,argc,rows=identity
    n=len(payloads(call,call&~3,*identity)[0]);idx=PlacementIndex(r)
    recs=None;workspace=None;journal=None
    for cave in idx.find(n,executable=True,limit=12):
        for state in idx.find(storage_size(cfg),writable=True,exclude=[(cave,cave+n)],limit=12):
            try:recs=recipes(x,r,cave,state,identity,reviewed=True)
            except (PatchError,ValueError):continue
            break
        if recs:break
    if not recs:
        if not helper:raise PatchError("No safe reuse storage; configure shared allocator")
        raw,workspace,journal=X.shared_workspace(src,[("reuse-code","code",n),("reuse-state","data",storage_size(cfg))],helper,stopped=stopped)
        if X.restore(raw,journal)!=bytes(original.data):raise PatchError("Workspace rollback differs")
        x=Xbe(raw);r=Analyzer(x,learn=False,cancel=stopped).run()
        if identities(x,r,draw=draw,capture=capture,copy=copy,hd=hd,generation=generation)!=identity:raise PatchError("Expanded reuse identities differ")
        loc={v["name"]:v["va"] for v in workspace["layout"]["components"]}
        cave,state=loc["reuse-code"],loc["reuse-state"]
        recs=recipes(x,r,cave,state,identity,reviewed=True)
    trial=checked_session(x,recs)
    if stopped() or Xbe.load(str(src)).sha256()!=original.sha256():raise PatchError("Cancelled or original changed")
    out.mkdir()
    try:
        exe=out/src.name;exe.write_bytes(trial.xbe.data)
        d=descriptor(original,trial.xbe,exe.name,call,cave,state,"hd_region_composite" if hd else "persistent_frame_copy" if copy else "persistent_game_draw" if capture else "persistent_scene_draw" if draw else "persistent_scene_reuse",pair_info={
            "scene_configuration":cfg,"scene_target":target,"scene_apis":apis,"scene_presentation_argc":argc,"reuse_boundaries":rows})
        meta={"source_sha256":original.sha256(),"patched_sha256":trial.xbe.sha256(),"stage":"hd-region-composite" if hd else "persistent-frame-copy" if copy else "persistent-game-draw" if capture else "persistent-scene-draw" if draw else "persistent-scene-recreation" if generation else "persistent-scene-reuse",
              "patch_ids":[r.id for r in recs],"target_resolution":[1280,720] if hd else []}
        row={"path":exe.name,"source_sha256":meta["source_sha256"],"patched_sha256":meta["patched_sha256"],"status":"patched","configuration":C.binding(exe.name,meta)}
        config=C.write(out,[row],src.parent);C.verify(out,config,[row]);d["static_configuration"]=config
        (out/(exe.name+".xbetune-patch.json")).write_text(json.dumps(trial.journal(),indent=2),encoding="utf-8")
        if journal is not None:
            (out/(exe.name+".xbetune-workspace.json")).write_text(json.dumps(journal,indent=2),encoding="utf-8")
            d["shared_workspace"]=workspace;d["rollback_order"]=[".xbetune-patch.json",".xbetune-workspace.json"]
        (out/(exe.name+".xbetune-probe.json")).write_text(json.dumps(d,indent=2),encoding="utf-8")
        if Xbe.load(str(exe)).sha256()!=d["patched_sha256"]:raise PatchError("Candidate readback differs")
    except Exception:
        shutil.rmtree(out);raise
    return d
