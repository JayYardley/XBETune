"""Read-only standard Xbox gamepad XInputGetState return observation.

Public ABI/layout cross-reference:
https://github.com/Cxbx-Reloaded/Cxbx-Reloaded/blob/master/src/core/hle/XAPI/Xapi.h
Never synthesize input, retain handles/pointers, or modify caller-owned data.
Only completed, successful, conventional two-argument stdcall sites.
Counts indicate input activity, not gameplay or causal proof of injection.
"""
import struct
from .engine_experiments import direct_target,stack_abi
from .runtime_graphics import Code,u32,_rel32
from .patch import PatchError
from .xbdm_reader import DebugError

MAX_SITES=4
FIELDS=("polls","successful_polls","start_polls","a_polls","forward_polls",
        "left_polls","right_polls","backward_polls","look_polls","invalid_buffer_polls")
SIZE=4*len(FIELDS)

def sites(x,res):
    found=set()
    for f in res.funcs.values():
        for va,target in getattr(f,"calls",()):
            sy=res.symbols.get(target)
            sig=getattr(sy,"sig",None) or {}
            if getattr(sy,"base",None)!="XInputGetState" or getattr(sy,"ltcg",True) or sig.get("conv")!="stdcall" or len(sig.get("params",()))!=2:continue
            try:
                old,actual=direct_target(x,res,va)
                if actual!=target:continue
                stack_abi(res,target,8)
                sec=x.section_of_va(va)
                if not sec or not sec.flags&2 or va+5>sec.vaddr+min(sec.vsize,sec.raw_size):continue
                if any(va+i in res.xrefs or va+i in res.branch_destinations for i in range(1,5)):continue
            except (PatchError,ValueError,KeyError):continue
            found.add((va,target))
            if len(found)>MAX_SITES:return []
    return [list(p) for p in sorted(found)]

def blob(cave,target,state,*,poll_only=False):
    c=Code(cave)
    def inc(i):c.emit(b"\xf0\xff\x05"+u32(state+4*i))
    def j(op,label):c.jump(bytes.fromhex(op),label)
    c.emit(b"\xff\x74\x24\x08"*2+b"\xe8"+_rel32(cave+8,target)+b"\x9c\x60")
    inc(0)
    c.emit(b"\x83\x7c\x24\x1c\x00");j("0f85","done")
    inc(1)
    if poll_only:
        # XInputGetState is shared by controller types. Without a verified
        # device-specific layout, never dereference the output buffer.
        c.label("done");c.emit(b"\x61\x9d\xc2\x08\x00")
        return c.finish()
    # Original argument 2 after pushfd/pushad, and only after API success.
    c.emit(b"\x8b\x54\x24\x2c\x81\xfa"+u32(0x10000));j("0f82","bad")
    c.emit(b"\x81\xfa"+u32(0x7fffffe8));j("0f87","bad")
    c.emit(b"\xf7\xc2"+u32(3));j("0f85","bad")
    # Standard XINPUT_STATE: packet DWORD, digital WORD, analog bytes,
    # then four signed 16-bit sticks. Observe only; no guest pointer export.
    c.emit(b"\x66\xf7\x42\x04\x10\x00");j("0f84","no_start");inc(2)
    c.label("no_start");c.emit(b"\x80\x7a\x06\x40");j("0f82","no_a");inc(3)
    c.label("no_a")
    for i,offset,positive,label in ((4,16,True,"forward"),(5,14,False,"left"),(6,14,True,"right"),(7,16,False,"backward")):
        c.emit(b"\x66\x81\x7a"+bytes([offset])+struct.pack("<h",12000 if positive else -12000))
        j("0f8c" if positive else "0f8f","no_"+label);inc(i);c.label("no_"+label)
    c.emit(b"\x66\x81\x7a\x12"+struct.pack("<h",12000));j("0f8d","look")
    c.emit(b"\x66\x81\x7a\x12"+struct.pack("<h",-12000));j("0f8e","look")
    c.emit(b"\x66\x81\x7a\x14"+struct.pack("<h",12000));j("0f8d","look")
    c.emit(b"\x66\x81\x7a\x14"+struct.pack("<h",-12000));j("0f8f","done")
    c.label("look");inc(8);j("e9","done")
    c.label("bad");inc(9)
    c.label("done");c.emit(b"\x61\x9d\xc2\x08\x00")
    return c.finish()

def append(x,res,cave,state,code,hooks,rows,*,poll_only=False):
    if not rows:return code,hooks
    if rows!=sites(x,res) or state%4:raise PatchError("Input call identity differs")
    payload=bytearray(code);links=list(hooks)
    for call,target in rows:
        if any(call<v+len(raw) and v<call+5 for v,raw in links):raise PatchError("Input hook overlaps probe")
        va=cave+len(payload)
        payload.extend(blob(va,target,state,poll_only=poll_only))
        links.append((call,b"\xe8"+_rel32(call,va)))
    return bytes(payload),links

def decode(raw,*,poll_only=False):
    if len(raw)!=SIZE:raise DebugError("Incomplete input sample")
    out=dict(zip(FIELDS,struct.unpack("<"+"I"*len(FIELDS),raw)))
    if out["successful_polls"]>out["polls"] or any(out[k]>out["successful_polls"] for k in FIELDS[2:]):
        raise DebugError("Inconsistent input poll counters")
    if poll_only and any(out[k] for k in FIELDS[2:]):raise DebugError("Unexpected device-specific input counters")
    return {**out,"standard_layout_assumed":not poll_only,"poll_only":poll_only,"gameplay_verified":False}
