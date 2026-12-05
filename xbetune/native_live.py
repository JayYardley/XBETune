"""Continuous native RGB565 panel inside a private Xploder reservation.
No retail scanout writes or GPU resource allocation. Observed presentation
call rate is not measured completed frames. Memory stats require PASSIVE_LEVEL.
"""
import struct
from .runtime_graphics import Code,u32,_rel32,checked_session
from .runtime_inject import compile_payload
from .patch import Recipe,PatchError
from .workspace_reuse import reservation
from .sdk_profile import kernel_slot

STATE_HEADER=156
PANEL_OFFSET=256
PANEL_BYTES=128*80*2
STATE_BYTES=PANEL_OFFSET+PANEL_BYTES
WRAP=256

def slots(x):
    return tuple(kernel_slot(x,o) for o in (125,181,103))

def payload(cave,state,target,imports):
    body,entry=compile_payload(cave+WRAP,entry_name="xbt_native_live_tick")
    c=Code(cave)
    c.emit(b"\x9c\x60\xfc\xf0\xff\x05"+u32(state))
    c.emit(b"\x31\xc0\xba\x01\x00\x00\x00\xf0\x0f\xb1\x15"+u32(state+4))
    c.jump(b"\x0f\x85","done")
    c.emit(b"\x89\xe5\x83\xe4\xf0\x81\xec\x00\x02\x00\x00\x0f\xae\x04\x24")
    for slot in reversed(imports):c.emit(b"\xff\x35"+u32(slot) if slot is not None else b"\x6a\x00")
    c.emit(b"\x68"+u32(state)+b"\xe8"+_rel32(cave+len(c.data)+5,entry)+b"\x83\xc4\x10")
    c.emit(b"\x0f\xae\x0c\x24\x89\xec\xc7\x05"+u32(state+4)+bytes(4))
    c.label("done");c.emit(b"\x61\x9d\xe9"+_rel32(cave+len(c.data)+2,target))
    wrapper=c.finish()
    if len(wrapper)>WRAP:raise PatchError("Native live wrapper exceeds reservation")
    return wrapper+bytes(WRAP-len(wrapper))+body

def session(parent,cave,state,calls):
    pair=reservation(parent)
    if not pair or (cave,state)!=(pair[0].vaddr,pair[1].vaddr) or STATE_BYTES>pair[1].raw_size:raise PatchError("Native panel requires a larger empty RW reservation")
    if not isinstance(calls,list) or not 1<=len(calls)<=16 or any(type(v)!=int for v in calls) or len(set(calls))!=len(calls):raise PatchError("Invalid native panel hook list")
    target=None;rows=[]
    for call in calls:
        old=parent.read_va(call,5);sec=parent.section_of_va(call)
        if not old or old[0]!=0xe8 or not sec or not sec.executable or not sec.flags&2 or sec in pair:raise PatchError("Invalid native panel presentation call")
        dest=call+5+struct.unpack_from("<i",old,1)[0]
        t=parent.section_of_va(dest)
        if not t or not t.executable or not t.flags&2 or t in pair or (target is not None and target!=dest):raise PatchError("Invalid native panel presentation target")
        target=dest;rows.append((call,old))
    code=payload(cave,state,target,slots(parent))
    if len(code)>pair[0].raw_size:raise PatchError("Native panel code exceeds RX reservation")
    recs=[Recipe("native-live-code","Continuous private overlay panel",cave,bytes(len(code)),code,category="diagnostics")]
    hooks=[]
    for i,(call,old) in enumerate(rows):
        hook=b"\xe8"+_rel32(call,cave)
        recs.append(Recipe(f"native-live-hook-{i}","Redirect reviewed presentation call",call,old,hook,category="diagnostics"));hooks.append((call,hook))
    return checked_session(parent,recs),code,hooks

def decode(raw):
    if len(raw)!=STATE_HEADER:raise PatchError("Incomplete native panel metrics")
    v=struct.unpack("<39I",raw)
    def value(i):return v[i] if v[i]<=999 else None
    return {"presentation_entries":v[0],"panel_updates":v[6],"panel_initialized":v[2]==1,
            "presentation_calls_per_second":value(9),"free_ram_mib":value(10),"total_ram_mib":value(11),
            "minimum_free_ram_mib":value(12),"last_presentation_interval_ms":value(13),
            "history_ms":[n if n<=999 else None for n in v[15:39]],"private_panel_rendered":v[6]>0,
            "visible_pixels_verified":False,"surface_binding_verified":False}
