"""Reviewed state-block round trip for future injected compositing.

No drawing or target rebinding. Mutate only stage-zero texture and a known
fixed-function vertex format; compare four texture stages, vertex format,
stream zero and viewport. All other renderer state remains unverified.
"""
import struct
from .runtime_graphics import u32,_rel32
from .patch import PatchError

APIS={"block_create":("D3DDevice_CreateStateBlock",2),
      "block_capture":("D3DDevice_CaptureStateBlock",1),
      "block_apply":("D3DDevice_ApplyStateBlock",1),
      "block_delete":("D3DDevice_DeleteStateBlock",1),
      "get_texture":("D3DDevice_GetTexture2",1),
      "set_texture":("D3DDevice_SetTexture",2),
      "get_vertex":("D3DDevice_GetVertexShader",1),
      "set_vertex":("D3DDevice_SetVertexShader",1),
      "get_stream":("D3DDevice_GetStreamSource2",2),
      "get_viewport":("D3DDevice_GetViewport",1)}
STATUS,TOKEN,HR,ORIGINAL_REFS,RELEASED_REFS,QUERY_REFS,QUERY_RELEASED,DELETE_RETURNED,MUTATION_MASK,APPLY_MASK,FINAL_MASK=range(48,92,4)
TEXTURES=92
VERTEX=108
STREAM=112
STRIDE=116
VIEWPORT=120
READ_VERTEX=144
READ_STRIDE=148
READ_VIEWPORT=152
SIZE=176
ALL=0x7f # four texture bits, vertex format, stream0 identity/stride, viewport
RESULTS={0:"not_attempted",1:"original_context_unsupported",2:"stateblock_create_failed",
         3:"stateblock_token_missing",4:"mutation_mismatch_restored",
         5:"stateblock_selected_state_restored",6:"explicit_fallback_restored",
         7:"restoration_mismatch",8:"ambiguous_stateblock_token"}
QUARANTINE=7

def emit(c,state,apis,cfg,scene_texture,scene_view,scene_depth,*,on_mutated=None):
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
    def cmpword(k,v):c.emit(b"\x81\x3d"+a(k)+u32(v))
    def increment(k):c.emit(b"\xff\x05"+a(k))
    def keep(k):
        store(k);c.emit(b"\x85\xc0");je("sb_null_"+str(k))
        increment(ORIGINAL_REFS);c.label("sb_null_"+str(k))
    for i in range(4):
        push(i);call("get_texture");keep(TEXTURES+4*i)
    put(VERTEX,0xffffffff);push(state+VERTEX);call("get_vertex")
    put(STRIDE,0xffffffff);push(state+STRIDE);push(0);call("get_stream");keep(STREAM)
    for i in range(6):put(VIEWPORT+4*i,0xffffffff)
    push(state+VIEWPORT);call("get_viewport")
    # A supported fixed FVF and the full source viewport are deliberate
    # narrow eligibility requirements. No opaque shader handle is set.
    cmpword(VERTEX,2);je("sb_fvf_ok")
    cmpword(VERTEX,0x104);jne("sb_skip")
    c.label("sb_fvf_ok")
    for i,n in enumerate((0,0,*cfg["dimensions"],0,0x3f800000)):
        cmpword(VIEWPORT+4*i,n);jne("sb_skip")
    cmpword(STRIDE,0xffffffff);je("sb_skip")
    for k in [TEXTURES+i*4 for i in range(4)]+[STREAM]:
        load(k);c.emit(b"\x85\xc0");je("sb_alias_ok_"+str(k))
        for q in (scene_texture,scene_view,scene_depth):
            c.emit(b"\x3b\x05"+a(q));je("sb_skip")
        c.label("sb_alias_ok_"+str(k))
    # D3DSBT_ALL=1 is a reviewed ABI assumption; neither the symbol nor
    # desktop Direct3D documentation proves original Xbox behavior.
    push(state+TOKEN);push(1);call("block_create");store(HR)
    c.emit(b"\x85\xc0");c.jump(b"\x0f\x88","sb_create_fail")
    cmpword(TOKEN,0);je("sb_token_null")
    pushmem(TOKEN);call("block_capture")
    pushmem(scene_texture);push(0);call("set_texture")
    # Alternate between known XYZ and XYZRHW|TEX1 fixed-function formats.
    c.emit(b"\xb8\x04\x01\x00\x00")
    cmpword(VERTEX,2);je("sb_set_alt")
    c.emit(b"\xb8\x02\x00\x00\x00")
    c.label("sb_set_alt");c.emit(b"\x50");call("set_vertex")

    def readback(mask,tag,mutated=False):
        put(mask,0)
        def test(k,bit,label):
            c.emit(b"\x3b\x05"+a(k));jne("sb_diff_"+tag+label)
            c.emit(b"\x83\x0d"+a(mask)+bytes([bit]))
            c.label("sb_diff_"+tag+label)
        def release(label):
            c.emit(b"\x85\xc0");je("sb_no_query_"+tag+label)
            increment(QUERY_REFS);c.emit(b"\x50");call("release");increment(QUERY_RELEASED)
            c.label("sb_no_query_"+tag+label)
        for i in range(4):
            push(i);call("get_texture")
            test(scene_texture if mutated and i==0 else TEXTURES+i*4,1<<i,str(i))
            release(str(i))
        put(READ_VERTEX,0xffffffff);push(state+READ_VERTEX);call("get_vertex")
        load(READ_VERTEX)
        if mutated:
            cmpword(VERTEX,2);jne("sb_expect_two_"+tag)
            c.emit(b"\x3d\x04\x01\x00\x00");jump("sb_vertex_compare_"+tag)
            c.label("sb_expect_two_"+tag);c.emit(b"\x83\xf8\x02")
            c.label("sb_vertex_compare_"+tag);jne("sb_vertex_diff_"+tag)
            c.emit(b"\x83\x0d"+a(mask)+b"\x10")
            c.label("sb_vertex_diff_"+tag)
        else:test(VERTEX,16,"vertex")
        put(READ_STRIDE,0xffffffff);push(state+READ_STRIDE);push(0);call("get_stream")
        c.emit(b"\x3b\x05"+a(STREAM));jne("sb_stream_diff_"+tag)
        c.emit(b"\x8b\x0d"+a(READ_STRIDE)+b"\x3b\x0d"+a(STRIDE));jne("sb_stream_diff_"+tag)
        c.emit(b"\x83\x0d"+a(mask)+b"\x20")
        c.label("sb_stream_diff_"+tag);release("stream")
        for i in range(6):put(READ_VIEWPORT+4*i,0xffffffff)
        push(state+READ_VIEWPORT);call("get_viewport")
        for i in range(6):
            load(READ_VIEWPORT+4*i);c.emit(b"\x3b\x05"+a(VIEWPORT+4*i));jne("sb_view_diff_"+tag)
        c.emit(b"\x83\x0d"+a(mask)+b"\x40")
        c.label("sb_view_diff_"+tag)

    readback(MUTATION_MASK,"mut",True)
    if on_mutated is not None:
        cmpword(MUTATION_MASK,ALL);jne("sb_no_draw")
        cmpword(VERTEX,2);jne("sb_no_draw")
        on_mutated()
        c.label("sb_no_draw")
    pushmem(TOKEN);call("block_apply")
    readback(APPLY_MASK,"apply")
    # Deletion has no HRESULT. Verify selected state again afterwards.
    pushmem(TOKEN);call("block_delete");put(DELETE_RETURNED,1);put(TOKEN,0)
    readback(FINAL_MASK,"post")
    cmpword(APPLY_MASK,ALL);jne("sb_fallback")
    cmpword(FINAL_MASK,ALL);jne("sb_fallback")
    put(STATUS,4);cmpword(MUTATION_MASK,ALL);jne("sb_release")
    put(STATUS,5);jump("sb_release")
    c.label("sb_fallback")
    # Explicitly restore only the two intentionally changed settings.
    # If any selected state still differs, retain refs and flag restart.
    pushmem(TEXTURES);push(0);call("set_texture")
    pushmem(VERTEX);call("set_vertex")
    readback(FINAL_MASK,"fallback")
    cmpword(FINAL_MASK,ALL);jne("sb_quarantine")
    put(STATUS,6);jump("sb_release")
    c.label("sb_create_fail");put(STATUS,2)
    cmpword(TOKEN,0);je("sb_release")
    put(STATUS,8);jump("sb_release")
    c.label("sb_token_null");put(STATUS,3);jump("sb_release")
    c.label("sb_skip");put(STATUS,1)
    c.label("sb_release")
    for k in [STREAM]+[TEXTURES+i*4 for i in reversed(range(4))]:
        load(k);c.emit(b"\x85\xc0");je("sb_no_original_"+str(k))
        c.emit(b"\x50");call("release");increment(RELEASED_REFS)
        c.label("sb_no_original_"+str(k))
    jump("sb_finish")
    c.label("sb_quarantine");put(STATUS,QUARANTINE)
    c.label("sb_finish")
    for k in (TOKEN,STREAM,VERTEX,READ_VERTEX,*[TEXTURES+i*4 for i in range(4)]):put(k,0)

def summarize(raw,allocation,cfg):
    if len(raw)!=SIZE:raise PatchError("Incomplete state-block observation")
    status,token,hr,refs,released,q,qr,deleted,mut,applied,final=struct.unpack_from("<11I",raw,48)
    viewport=struct.unpack_from("<6I",raw,VIEWPORT)
    last_viewport=struct.unpack_from("<6I",raw,READ_VIEWPORT)
    expected=(0,0,*cfg["dimensions"],0,0x3f800000)
    if (status not in RESULTS or token or any(struct.unpack_from("<4I",raw,TEXTURES))
        or any(struct.unpack_from("<2I",raw,VERTEX)) or struct.unpack_from("<I",raw,READ_VERTEX)[0]
        or refs>5 or released>refs or q>20 or q!=qr or deleted not in (0,1)
        or any(v&~ALL for v in (mut,applied,final))
        or (status==0 and any((hr,refs,released,q,qr,deleted,mut,applied,final)))
        or (status in (1,2,3,8) and any((q,deleted,mut,applied,final)))
        or (status in (2,8) and not hr&0x80000000)
        or (status in (4,5,6,7) and (not deleted or hr&0x80000000 or viewport!=expected))
        or (deleted and bool(final&0x40)!=(last_viewport==expected))
        or (status in (4,5,6) and struct.unpack_from("<I",raw,STRIDE)[0]!=struct.unpack_from("<I",raw,READ_STRIDE)[0])
        or (status==7 and (released or final==ALL))
        or (status!=7 and released!=refs)
        or (status in (4,5) and (applied!=ALL or final!=ALL or (mut==ALL)!=(status==5)))
        or (status==6 and final!=ALL)):
        raise PatchError("Invalid state-block observation")
    return {**allocation,"stateblock_status":RESULTS[status],"stateblock_hresult":hr if status not in (0,1) else None,
            "selected_mutation_matched":mut==ALL if deleted else None,
            "selected_apply_matched":applied==ALL if deleted else None,
            "selected_final_matched":final==ALL if deleted else None,
            "mutation_match_mask":mut,"apply_match_mask":applied,"final_match_mask":final,
            "block_delete_returned":bool(deleted),"original_getter_refs_acquired":refs,
            "original_getter_refs_released":released,"readback_refs_released":qr,
            "resources_quarantined":status==7,"restart_recommended":status in (7,8),
            "all_graphics_state_restored_verified":False,"draw_performed":False,
            "pixel_shader_restored_verified":False,"sampler_state_restored_verified":False,
            "all_vertex_streams_restored_verified":False}
