"""Nested selected-state normalization for a reviewed offscreen draw.

Both exact setters must be discovered; no blend/depth/shader or GPU-state
guarantee follows from cache normalization. Recheck values after all outer
state/target restores, before freeing destination and source allocations.
"""
import struct
from . import deferred_render_state as R,deferred_sampler_state as T
from .runtime_graphics import u32
from .patch import PatchError

RENDER=496
SAMPLER=RENDER+R.SIZE
FINAL=SAMPLER+T.SIZE
SIZE=FINAL+4

def protected(cfg):
    a,b=R.protected(cfg),T.protected(cfg)
    for v,n in a:
        for w,m in b:
            if v<w+m and w<v+n:
                # A shared dirty flag word is the only allowed common span.
                if not (v==w==cfg["render_contract"]["dirty"]==cfg["sampler_contract"]["dirty"] and n==m==4):
                    raise PatchError("Render and sampler contracts overlap")
    return a+b

def emit(c,state,apis,cfg,draw):
    def sampler():T.emit(c,state+SAMPLER,apis,cfg,on_normalized=draw)
    R.emit(c,state+RENDER,apis,cfg,on_normalized=sampler)

def final(c,state,cfg):
    """Final selected-cache readback after original target restoration.
    Bit 0=render mismatch, bit 1=sampler mismatch. Skip untouched stages.
    """
    for base,M,key,bit in ((RENDER,R,"render_contract",1),(SAMPLER,T,"sampler_contract",2)):
        tag=str(bit)
        for v in (2,3,4):
            c.emit(b"\x83\x3d"+u32(state+base+M.STATUS)+bytes([v]));c.jump(b"\x0f\x84","norm_final_check"+tag)
        c.jump(b"\xe9","norm_final_end"+tag)
        c.label("norm_final_check"+tag)
        for i,row in enumerate(cfg[key]["fields"]):
            c.emit(b"\xa1"+u32(row["slot"])+b"\x3b\x05"+u32(state+base+M.ORIGINAL+4*i))
            c.jump(b"\x0f\x85","norm_final_bad"+tag)
        c.jump(b"\xe9","norm_final_end"+tag)
        c.label("norm_final_bad"+tag)
        c.emit(b"\x83\x0d"+u32(state+FINAL)+bytes([bit]))
        c.label("norm_final_end"+tag)

def summarize(raw,draw):
    if len(raw)!=SIZE:raise PatchError("Incomplete normalized draw observation")
    r=R.summarize(raw[RENDER:RENDER+R.SIZE],{})
    t=T.summarize(raw[SAMPLER:SAMPLER+T.SIZE],{})
    final=struct.unpack_from("<I",raw,FINAL)[0]
    rs,ts=(struct.unpack_from("<I",raw,base+M.STATUS)[0] for base,M in ((RENDER,R),(SAMPLER,T)))
    if (final&~3 or (final&1 and rs not in (2,3,4)) or (final&2 and ts not in (2,3,4))
        or (ts and rs not in (2,4)) or (draw["draw_call_returned"] and (rs not in (2,4) or ts not in (2,4)))
        or (draw["offscreen_composite_status"]=="draw_returned_idle_observed" and (rs!=2 or ts!=2 or final))
        or ((rs==4 or ts==4 or final) and not draw["resources_quarantined"])):
        raise PatchError("Inconsistent normalized compositor observation")
    return {**draw,"render_normalization":r["deferred_state_status"],"sampler_normalization":t["sampler_status"],
            "selected_cache_restore_mismatch_mask":final,
            "selected_cache_restored":rs==2 and ts==2 and not final,
            "blend_depth_programmed":False,"all_graphics_state_restored_verified":False,
            "gpu_state_verified":False,"hd_output_verified":False}
