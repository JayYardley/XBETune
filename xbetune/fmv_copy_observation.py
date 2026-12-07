"""Passive Bink copy entry observation. No resource reads or new calls.

The original call owns its stack cleanup and result. The wrapper restores
GPRs/flags and tail-jumps to the original target. Only scalar arguments and
destination non-nullness are recorded; no raw pointers leave the call.
"""
import struct
from .patch import PatchError
from .runtime_graphics import Code,u32,_rel32
from . import fmv_copy_flow

SIZE=32
KIND="fmv_copy_arguments"

def blob(cave,target,state):
    c=Code(cave)
    def a(n):return u32(state+n)
    c.emit(b"\x9c\x60\xb8"+u32(1)+b"\x87\x05"+a(0)+b"\x85\xc0")
    c.jump(b"\x0f\x85","fault")
    c.emit(b"\x83\x3d"+a(4)+b"\xff")
    c.jump(b"\x0f\x84","saturated")
    # PUSHFD/PUSHAD: original arguments start at ESP+40.
    # Handle, destination, pitch, height, x, y, conversion flags.
    c.emit(b"\x8b\x44\x24\x30\x8b\x54\x24\x34\x8b\x4c\x24\x40")
    c.emit(b"\x31\xdb\x83\x7c\x24\x2c\x00\x0f\x95\xc3")
    c.emit(b"\x83\x3d"+a(4)+b"\x00")
    c.jump(b"\x0f\x84","save")
    for op,offset in ((b"\x3b\x05",16),(b"\x3b\x15",20),(b"\x3b\x0d",24),(b"\x3b\x1d",28)):
        c.emit(op+a(offset));c.jump(b"\x0f\x85","changed")
    c.jump(b"\xe9","save")
    c.label("changed");c.emit(b"\xff\x05"+a(8))
    c.label("save")
    c.emit(b"\xa3"+a(16)+b"\x89\x15"+a(20)+b"\x89\x0d"+a(24)+b"\x89\x1d"+a(28)+b"\xff\x05"+a(4))
    c.jump(b"\xe9","unlock")
    c.label("saturated");c.emit(b"\xc7\x05"+a(12)+u32(1))
    c.label("unlock");c.emit(b"\xc7\x05"+a(0)+u32(0))
    c.jump(b"\xe9","done")
    c.label("fault");c.emit(b"\xc7\x05"+a(12)+u32(1))
    c.label("done");c.emit(b"\x61\x9d")
    c.emit(b"\xe9"+_rel32(cave+len(c.data),target))
    return c.finish()

def sites(x,res,*,stopped=lambda:False):
    inventory=fmv_copy_flow.inspect(x,res,stopped=stopped)
    rows=inventory.get("leads",[])
    if stopped() or inventory.get("truncated") or len(rows)!=1:return []
    return [rows[0]["copy_call_va"]]

def check_target(res,target):
    f=res.funcs.get(target)
    return bool(f and fmv_copy_flow._copy_name(getattr(f,"name",None))
        and 0<f.size<=fmv_copy_flow.MAX_FUNCTION_BYTES
        and fmv_copy_flow._copy_cleanup(res.disasm_function(target)))

def summarize(raw):
    if len(raw)!=SIZE:raise PatchError("Invalid FMV copy sample length")
    lock,n,changes,fault,pitch,height,flags,dest=struct.unpack("<8I",raw)
    if lock or fault not in (0,1) or changes>max(0,n-1) or dest not in (0,1) or (not n and (pitch or height or flags or dest)):
        raise PatchError("Unstable or invalid FMV copy sample")
    return {"surface_kind":KIND,"observed_requests":n,"argument_changes":changes,
        "coverage_incomplete":bool(fault),"last_pitch_bytes":(pitch if pitch<2**31 else pitch-2**32) if n else None,
        "last_destination_height":height if n else None,"last_conversion_flags":flags if n else None,
        "last_destination_nonnull":bool(dest) if n else None,
        "actual_render_target_verified":False,"lock_success_verified":False,
        "copy_completed_verified":False,"resource_identity_matched":False}

def clean(v):
    n=v.get("observed_requests");changes=v.get("argument_changes")
    if type(n)!=int or not 0<=n<=0xffffffff or type(changes)!=int or not 0<=changes<=max(0,n-1):return None
    if type(v.get("coverage_incomplete"))!=bool:return None
    proof=("actual_render_target_verified","lock_success_verified","copy_completed_verified","resource_identity_matched")
    if any(v.get(k) is not False for k in proof):return None
    pitch,height,flags,dest=(v.get(k) for k in ("last_pitch_bytes","last_destination_height","last_conversion_flags","last_destination_nonnull"))
    if n:
        if type(pitch)!=int or not -2**31<=pitch<2**31 or any(type(a)!=int or not 0<=a<=0xffffffff for a in (height,flags)) or type(dest)!=bool:return None
    elif any(a is not None for a in (pitch,height,flags,dest)):return None
    keys=("surface_kind","observed_requests","argument_changes","coverage_incomplete","last_pitch_bytes",
        "last_destination_height","last_conversion_flags","last_destination_nonnull",*proof)
    return {"mode":"surface_observation",**{k:v[k] for k in keys}}
