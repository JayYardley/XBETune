"""One-shot reviewed target/depth/viewport round trip, without a draw.

Borrowed SDK getter reference ownership is an explicit experiment contract,
not established by a symbol or an emulator model. Keep original references
until restore readback, and quarantine on mismatch rather than freeing a
possibly still-bound resource. No retry and no automatic HD mode change.
"""
import struct
from .runtime_graphics import u32,_rel32
from .patch import PatchError

APIS={"get_target":("D3DDevice_GetRenderTarget2",0),
      "get_depth":("D3DDevice_GetDepthStencilSurface2",0),
      "get_viewport":("D3DDevice_GetViewport",1),
      "set_target":("D3DDevice_SetRenderTarget",2),
      "set_viewport":("D3DDevice_SetViewport",1)}
ROUND,ORIGINAL_TARGET,ORIGINAL_DEPTH,ORIGINAL_REFS,RELEASED_REFS=range(48,68,4)
SAVED_VIEWPORT=68
READ_VIEWPORT=92
QUERY_REFS=116
QUERY_RELEASED=120
SIZE=124
RESULTS={0:"not_attempted",1:"original_context_mismatch",2:"binding_mismatch_restored",
         3:"binding_and_restore_readback_matched",4:"restore_readback_mismatch"}

def emit(c,state,apis,cfg,scene_view,scene_depth,scene_texture,*,on_bound=None):
    """Insert after successful allocation. ESI belongs to the caller.
    The caller sets allocation success and performs cleanup after we return.
    All borrowed calls must preserve nonvolatile registers (stdcall).
    """
    w,h=cfg["dimensions"]
    depth=cfg["depth_format"] is not None
    retry=cfg.get("restore_viewport_retry") is True
    if "restore_viewport_retry" in cfg and not retry:raise PatchError("Invalid viewport retry contract")
    def a(k):return u32(state+k)
    def put(k,v):c.emit(b"\xc7\x05"+a(k)+u32(v))
    def load(k):c.emit(b"\xa1"+a(k))
    def push(k):c.emit(b"\x68"+u32(k))
    def pushmem(k):c.emit(b"\xff\x35"+a(k))
    def call(k):c.emit(b"\xe8"+_rel32(c.va+len(c.data),apis[k]))
    def jump(label):c.jump(b"\xe9",label)
    def jne(label):c.jump(b"\x0f\x85",label)
    def je(label):c.jump(b"\x0f\x84",label)
    def cmpword(k,v):c.emit(b"\x81\x3d"+a(k)+u32(v))
    def increment(k):c.emit(b"\xff\x05"+a(k))
    def snapshot(k,api):
        call(api);c.emit(b"\xa3"+a(k)+b"\x85\xc0")
        je("round_null_"+api);increment(ORIGINAL_REFS);c.label("round_null_"+api)
    snapshot(ORIGINAL_TARGET,"get_target")
    snapshot(ORIGINAL_DEPTH,"get_depth")
    # Require the full original viewport, not a guessed partial HUD or
    # letterbox pass. Sentinel initialization avoids stale getter output.
    for i in range(6):put(SAVED_VIEWPORT+4*i,0xffffffff)
    push(state+SAVED_VIEWPORT);call("get_viewport")
    for i,n in enumerate((0,0,w,h,0,0x3f800000)):
        cmpword(SAVED_VIEWPORT+4*i,n);jne("round_skip")
    load(ORIGINAL_TARGET);c.emit(b"\x85\xc0");je("round_skip")
    for k in (ORIGINAL_DEPTH,scene_view,scene_texture,scene_depth):
        c.emit(b"\x3b\x05"+a(k));je("round_skip")
    load(ORIGINAL_DEPTH);c.emit(b"\x85\xc0")
    (je if depth else jne)("round_skip")
    if depth:
        for k in (scene_view,scene_texture,scene_depth):
            c.emit(b"\x3b\x05"+a(k));je("round_skip")

    def bind(color,z):
        pushmem(z);pushmem(color);call("set_target")
        # SetRenderTarget may reset the viewport; restore it explicitly.
        push(state+SAVED_VIEWPORT);call("set_viewport")

    def readback(color,z,tag):
        # EBX = matching snapshot. Getters acquire references; release
        # each non-null returned reference once, even on identity mismatch.
        c.emit(b"\xbb\x01\x00\x00\x00")
        for k,api in ((color,"get_target"),(z,"get_depth")):
            call(api)
            c.emit(b"\x3b\x05"+a(k));je("round_match_"+tag+api)
            c.emit(b"\x31\xdb")
            c.label("round_match_"+tag+api)
            c.emit(b"\x85\xc0");je("round_no_ref_"+tag+api)
            increment(QUERY_REFS);c.emit(b"\x50");call("release");increment(QUERY_RELEASED)
            c.label("round_no_ref_"+tag+api)
        for i in range(6):put(READ_VIEWPORT+4*i,0xffffffff)
        push(state+READ_VIEWPORT);call("get_viewport")
        for i in range(6):
            load(READ_VIEWPORT+4*i)
            c.emit(b"\x3b\x05"+a(SAVED_VIEWPORT+4*i));jne("round_view_mismatch_"+tag)
        jump("round_read_done_"+tag)
        c.label("round_view_mismatch_"+tag)
        if retry and tag=="old":
            # Only retry the original viewport when original target and
            # depth were both independently observed. Hold original refs.
            # Never retry unknown bindings or a failed target restoration.
            c.emit(b"\x85\xdb");je("round_read_done_"+tag)
            push(state+SAVED_VIEWPORT);call("set_viewport")
            readback(color,z,"retry")
            jump("round_read_done_"+tag)
        c.emit(b"\x31\xdb")
        c.label("round_read_done_"+tag)

    bind(scene_view,scene_depth)
    readback(scene_view,scene_depth,"new")
    put(ROUND,2);c.emit(b"\x85\xdb");je("round_restore")
    put(ROUND,3)
    if on_bound is not None:on_bound()
    c.label("round_restore")
    bind(ORIGINAL_TARGET,ORIGINAL_DEPTH)
    readback(ORIGINAL_TARGET,ORIGINAL_DEPTH,"old")
    c.emit(b"\x85\xdb");je("round_quarantine")
    jump("round_release")
    c.label("round_skip");put(ROUND,1)
    c.label("round_release")
    for k in (ORIGINAL_DEPTH,ORIGINAL_TARGET):
        load(k);c.emit(b"\x85\xc0");je("round_no_original_"+str(k))
        c.emit(b"\x50");call("release");increment(RELEASED_REFS)
        c.label("round_no_original_"+str(k))
    jump("round_end")
    c.label("round_quarantine")
    put(ROUND,4)
    # Original and new allocation refs deliberately stay held for this
    # process if restore is not observed. No attempt to fix via raw writes.
    c.label("round_end")
    for k in (ORIGINAL_TARGET,ORIGINAL_DEPTH):put(k,0)

def summarize(raw,allocation,cfg):
    if len(raw)!=SIZE:raise PatchError("Incomplete target round-trip observation")
    v=struct.unpack_from("<19I",raw,48)
    stage,rt,z,refs,released=v[:5]
    queries,query_released=v[-2:]
    original_viewport=v[5:11];final_viewport=v[11:17]
    expected_refs=2 if cfg["depth_format"] is not None else 1
    expected_viewport=(0,0,*cfg["dimensions"],0,0x3f800000)
    retry=cfg.get("restore_viewport_retry") is True
    if "restore_viewport_retry" in cfg and not retry:raise PatchError("Invalid viewport retry contract")
    if (stage not in RESULTS or rt or z or refs>2 or released>refs or queries>(6 if retry else 4)
        or query_released!=queries or (stage==0 and (refs or released or queries))
        or (stage==4 and released) or (stage!=4 and refs!=released)
        or (stage in (2,3,4) and (refs!=expected_refs or original_viewport!=expected_viewport))
        or (stage in (2,3) and (queries<expected_refs or final_viewport!=expected_viewport))
        or (stage==3 and queries not in ((2*expected_refs,3*expected_refs) if retry else (2*expected_refs,)))
        or (stage==1 and queries)):
        raise PatchError("Invalid target round-trip observation")
    extra={"viewport_retry_supported":True,"viewport_retry_observed":True if stage==3 and queries==3*expected_refs else None} if retry else {}
    return {**allocation,**extra,"binding_status":RESULTS[stage],"binding_attempted":stage in (2,3,4),
            "temporary_binding_readback_matched":True if stage==3 else False if stage==2 else None,
            "restoration_readback_matched":True if stage in (2,3) else False if stage==4 else None,
            "original_getter_refs_acquired":refs,"original_getter_refs_released":released,
            "readback_refs_released":query_released,"resources_quarantined":stage==4,
            "render_target_changed":True if stage==3 else None if stage in (2,4) else False,
            "all_graphics_state_restored_verified":False,"restart_recommended":stage==4,
            "hd_output_verified":False}
