"""One-shot reviewed offscreen SD-to-720p textured draw diagnostic.

Never binds the game's display buffer for drawing. The pattern source and
720p destination are separate newly allocated resources. No pixel readback,
display-mode change, game-scene redirection or successful raster claim.
"""
import struct
from . import direct_scene_binding as B,direct_scene_state as S,direct_composite_geometry as G
from .runtime_graphics import u32,_rel32
from .patch import PatchError
from . import direct_scene_pixels as P,normalized_scene_state as N

APIS={**B.APIS,**S.APIS,
      "clear":("D3DDevice_Clear",6),"draw":("D3DDevice_DrawVerticesUP",4),
      "get_pixel":("D3DDevice_GetPixelShader",2),
      "idle":("D3D_KickOffAndWaitForIdle",0),"busy":("D3DDevice_IsBusy",0)}
SB_BASE=128
STATUS,QUARANTINE,DEST,DEST_HR,DEST_OWNED,DEST_RELEASED,CLEAR_COUNT,DRAW_RETURNED,IDLE_COUNT,PIXEL,QUERY_REFS,QUERY_RELEASED=range(304,352,4)
OUTPUT_VIEWPORT=352
READ_VIEWPORT=376
VERTICES=400
SIZE=496
RESULTS={0:"not_attempted",1:"destination_hresult_failure",2:"destination_null",3:"destination_alias",
         4:"source_clear_not_idle",5:"destination_binding_mismatch",6:"destination_clear_not_idle",
         7:"selected_draw_context_unsupported",8:"draw_returned_idle_observed",
         9:"draw_returned_busy",10:"state_restoration_mismatch",11:"original_restoration_mismatch",
         12:"ambiguous_destination_output"}

def emit(c,state,apis,cfg,scene_texture,scene_view,scene_depth,*,pixels=False,normalized=False,retained_dest=None,source_draw=None,source_ready=False):
    if source_ready and source_draw is not None:raise PatchError("Conflicting source operations")
    if retained_dest is not None and (pixels or normalized):raise PatchError("Separate retained draw stage required")
    norm_state=state+(P.SIZE-SIZE if pixels else 0)
    def a(k):return u32(state+k)
    def put(k,v):c.emit(b"\xc7\x05"+a(k)+u32(v))
    def load(k):c.emit(b"\xa1"+a(k))
    def store(k):c.emit(b"\xa3"+a(k))
    def push(v):c.emit(b"\x68"+u32(v))
    def pushmem(k):c.emit(b"\xff\x35"+a(k))
    def call(k):c.emit(b"\xe8"+_rel32(c.va+len(c.data),apis[k]))
    def jump(k):c.jump(b"\xe9",k)
    def je(k):c.jump(b"\x0f\x84",k)
    def jne(k):c.jump(b"\x0f\x85",k)
    def cmp(k,v):c.emit(b"\x81\x3d"+a(k)+u32(v))
    def inc(k):c.emit(b"\xff\x05"+a(k))
    def idle(fail,status):
        call("idle");inc(IDLE_COUNT);call("busy")
        c.emit(b"\x84\xc0");je("draw_idle_"+str(status))
        put(STATUS,status);put(QUARANTINE,1);jump(fail)
        c.label("draw_idle_"+str(status))
    def clear(color):
        # Xbox target mask is RGBA=0xf0, not desktop D3DCLEAR_TARGET=1.
        for v in (0,0x3f800000,color,0xf0,0,0):push(v)
        call("clear");inc(CLEAR_COUNT)
    def dest_matches(tag,fail):
        c.emit(b"\xbb\x01\x00\x00\x00")
        for key,api in ((DEST,"get_target"),(None,"get_depth")):
            call(api)
            if key is None:c.emit(b"\x85\xc0")
            else:c.emit(b"\x3b\x05"+a(key))
            je("draw_id_"+tag+api);c.emit(b"\x31\xdb")
            c.label("draw_id_"+tag+api);c.emit(b"\x85\xc0");je("draw_no_ref_"+tag+api)
            inc(QUERY_REFS);c.emit(b"\x50");call("release");inc(QUERY_RELEASED)
            c.label("draw_no_ref_"+tag+api)
        c.emit(b"\x85\xdb");je(fail)
        for i in range(6):put(READ_VIEWPORT+i*4,0xffffffff)
        push(state+READ_VIEWPORT);call("get_viewport")
        for i,v in enumerate((0,0,1280,720,0,0x3f800000)):
            cmp(READ_VIEWPORT+i*4,v);jne(fail)

    def operation():
        # B has positively read back the new source target. Allocate a
        # separate destination; never use an original game resource here.
        if retained_dest is not None:
            load(retained_dest);c.emit(b"\x85\xc0");je("draw_allocate_dest")
            store(DEST);jump("draw_check_dest")
            c.label("draw_allocate_dest")
        for v in (state+DEST,cfg["color_format"],720,1280):push(v)
        call("depth");store(DEST_HR);c.emit(b"\x85\xc0");c.jump(b"\x0f\x88","draw_dest_fail")
        if retained_dest is not None:c.label("draw_check_dest")
        load(DEST);c.emit(b"\x85\xc0");je("draw_dest_null")
        for k in (scene_texture,scene_view,scene_depth,B.ORIGINAL_TARGET,B.ORIGINAL_DEPTH):
            c.emit(b"\x3b\x05"+a(k));je("draw_dest_alias")
        put(DEST_OWNED,1)
        if retained_dest is not None:store(retained_dest)
        if not source_ready:
            clear(0xff000000 if source_draw is not None else 0xff4080c0)
            if source_draw is not None:source_draw()
            idle("draw_operation_end",4)
        for i,v in enumerate((0,0,1280,720,0,0x3f800000)):put(OUTPUT_VIEWPORT+i*4,v)
        push(0);pushmem(DEST);call("set_target")
        push(state+OUTPUT_VIEWPORT);call("set_viewport")
        dest_matches("initial","draw_dest_mismatch")
        clear(0xff000000);idle("draw_operation_end",6)
        # Explicit 4:3 *test pattern* only, not inferred game aspect.
        data,_=G.geometry(cfg["dimensions"],cfg["color_format"],"4:3")
        for i,v in enumerate(struct.unpack("<24I",data)):put(VERTICES+i*4,v)
        put(STATUS,7)
        # The pixel shader getter contract is reviewed separately; refuse
        # the entire mutation if the initial value is not explicitly null.
        put(PIXEL,0xffffffff);push(state+PIXEL);push(0);call("get_pixel")
        cmp(PIXEL,0);jne("draw_operation_end")
        def draw():
            # S proved the new stage-zero binding and XYZRHW|TEX1 FVF.
            # Require other texture stages unbound and a null pixel shader
            # through the explicitly reviewed GetPixelShader(0,...) contract.
            for i in range(1,4):
                cmp(SB_BASE+S.TEXTURES+4*i,0);jne("draw_callback_end")
            put(PIXEL,0xffffffff);push(state+PIXEL);push(0);call("get_pixel")
            cmp(PIXEL,0);jne("draw_callback_end")
            dest_matches("pre_draw","draw_callback_end")
            def submit():
                for v in (G.STRIDE,state+VERTICES,G.COUNT,G.PRIMITIVE):push(v)
                call("draw");put(DRAW_RETURNED,1)
                idle("draw_submit_end",9)
                put(STATUS,8)
                c.label("draw_submit_end")
            if normalized:N.emit(c,norm_state,apis,cfg,submit)
            else:submit()
            c.label("draw_callback_end")
        S.emit(c,state+SB_BASE,apis,{**cfg,"dimensions":[1280,720]},
               scene_texture-SB_BASE,DEST-SB_BASE,scene_depth-SB_BASE,on_mutated=draw)
        put(PIXEL,0xffffffff);push(state+PIXEL);push(0);call("get_pixel")
        cmp(PIXEL,0);jne("draw_state_mismatch")
        cmp(SB_BASE+S.STATUS,S.QUARANTINE);jne("draw_check_state")
        c.label("draw_state_mismatch")
        put(STATUS,10);put(QUARANTINE,1);jump("draw_operation_end")
        c.label("draw_check_state")
        # Even a failed/missing token can leave uncertain state; distinguish
        # this from successful draw and verified selected restoration.
        cmp(SB_BASE+S.STATUS,8);jne("draw_operation_end")
        put(STATUS,10);put(QUARANTINE,1);jump("draw_operation_end")
        c.label("draw_dest_fail");put(STATUS,1)
        cmp(DEST,0);je("draw_operation_end")
        put(STATUS,12);jump("draw_operation_end")
        c.label("draw_dest_null");put(STATUS,2);jump("draw_operation_end")
        c.label("draw_dest_alias");put(STATUS,3);jump("draw_operation_end")
        c.label("draw_dest_mismatch");put(STATUS,5)
        c.label("draw_operation_end")
    B.emit(c,state,apis,cfg,scene_view,scene_depth,scene_texture,on_bound=operation)
    cmp(B.ROUND,4);jne("draw_after_restore")
    put(STATUS,11);put(QUARANTINE,1)
    c.label("draw_after_restore")
    if normalized:
        N.final(c,norm_state,cfg)
        shift=norm_state-state
        for off in (N.RENDER+N.R.STATUS,N.SAMPLER+N.T.STATUS):
            cmp(shift+off,4);je("norm_failed")
        cmp(shift+N.FINAL,0);je("norm_checked")
        c.label("norm_failed");put(QUARANTINE,1)
        cmp(STATUS,11);je("norm_checked")
        put(STATUS,10)
        c.label("norm_checked")
    cmp(QUARANTINE,0);jne("draw_finish")
    cmp(DEST_OWNED,1);jne("draw_finish")
    if pixels:
        cmp(STATUS,8);jne("pixel_release")
        P.emit(c,state,apis,cfg,DEST)
        cmp(P.STATUS,2);c.jump(b"\x0f\x84","draw_finish")
        c.label("pixel_release")
    if retained_dest is None:
        pushmem(DEST);call("release");put(DEST_RELEASED,1)
    c.label("draw_finish");put(DEST,0);put(PIXEL,0)

def summarize(raw,allocation,cfg,*,pixels=False,normalized=False,retain_destination=False,source_ready=False):
    if len(raw)!=(N.SIZE+(P.SIZE-SIZE if pixels else 0) if normalized else P.SIZE if pixels else SIZE):raise PatchError("Incomplete offscreen draw observation")
    status,q,dest,hr,owned,released,clears,draw,idles,pixel,refs,rr=struct.unpack_from("<12I",raw,STATUS)
    expected_clears=1 if source_ready else 2
    retained=pixels and struct.unpack_from("<I",raw,P.STATUS)[0]==2
    if pixels:P.layout(raw[:P.SIZE],cfg)
    b=B.summarize(raw[:B.SIZE],allocation,cfg)
    sb_raw=bytes(48)+raw[SB_BASE+48:SB_BASE+S.SIZE]
    sb=S.summarize(sb_raw,{}, {**cfg,"dimensions":[1280,720]})
    if (status not in RESULTS or q not in (0,1) or dest or pixel or owned not in (0,1)
        or released!=(0 if q or retained or retain_destination else owned) or clears>expected_clears or draw not in (0,1) or idles>3
        or refs>4 or refs!=rr or idles!=clears+draw
        or (status==0 and any((q,owned,clears,draw,idles,refs)))
        or (status in (1,2,3,12) and (owned or clears or draw))
        or (status in (1,12) and not hr&0x80000000)
        or (status==8 and (not draw or clears!=expected_clears or q or b["restoration_readback_matched"] is not True))
        or (status in (4,6,9,10,11) and not q)
        or (q and status not in (4,6,9,10,11))
        or (pixels and struct.unpack_from("<I",raw,P.STATUS)[0]!=0 and status!=8)
        or (draw and (clears!=expected_clears or not owned or sb["selected_mutation_matched"] is not True))
        or (b["restoration_readback_matched"] is False and status!=11)
        or (status==8 and sb["selected_final_matched"] is not True)
        or (status in (4,5,6,7,8,9,10) and not owned)
        or (source_ready and status==4)
        or (status in (4,5) and (clears!=expected_clears-1 or draw))
        or (status in (6,7) and (clears!=expected_clears or draw))
        or (status==9 and (not draw or clears!=expected_clears))
        or (status not in (0,11) and b["temporary_binding_readback_matched"] is not True)
        or (status not in (0,11) and b["restoration_readback_matched"] is not True)):
        raise PatchError("Invalid offscreen composite observation")
    result={**b,"offscreen_composite_status":RESULTS[status],
            "stateblock_status":sb["stateblock_status"],
            "selected_state_restored":sb["selected_final_matched"],
            "clear_calls_returned":clears,"draw_call_returned":bool(draw),
            "idle_wait_calls_returned":idles,"destination_release_returned":bool(released),
            "resources_quarantined":bool(q),"restart_recommended":bool(q) or retained or status in (3,12),
            "private_destination_retained":bool(retained),
            "destination_release_deferred_to_owner":bool(retain_destination and owned),
            "offscreen_output_dimensions":[1280,720],"test_pattern_aspect":"4:3",
            "nominal_destination_pixel_bytes":1280*720*G.COLOR[cfg["color_format"]],
            "pixels_verified":False,"gpu_completion_verified":False,
            "all_graphics_state_restored_verified":False,"hd_output_verified":False}
    return N.summarize(raw[:SIZE]+raw[P.SIZE:] if pixels else raw,result) if normalized else result
