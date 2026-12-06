"""Continuous native RGB565 panel inside a private Xploder reservation.
No retail scanout writes or GPU resource allocation. Observed presentation
call rate is not measured completed frames. Memory stats require PASSIVE_LEVEL.
"""
import struct
from .runtime_graphics import Code,u32,_rel32,checked_session
from .runtime_inject import compile_payload
from .patch import Recipe,PatchError
from .workspace_reuse import reservation,subregion,fits
from .sdk_profile import kernel_slot

STATE_HEADER=156
PANEL_OFFSET=256
PANEL_BYTES=128*80*2
STATE_BYTES=PANEL_OFFSET+PANEL_BYTES
WRAP=256

def slots(x):
    return tuple(kernel_slot(x,o) for o in (125,181,103))

def payload(cave,state,target,imports,*,metrics_only=False,runtime_resolve=False,indirect_slot=None):
    body,entry=compile_payload(cave+WRAP,entry_name="xbt_native_metrics_resolved_tick" if runtime_resolve else "xbt_native_metrics_tick" if metrics_only else "xbt_native_live_tick")
    c=Code(cave)
    c.emit(b"\x9c\x60\xfc\xf0\xff\x05"+u32(state))
    c.emit(b"\x31\xc0\xba\x01\x00\x00\x00\xf0\x0f\xb1\x15"+u32(state+4))
    c.jump(b"\x0f\x85","done")
    c.emit(b"\x89\xe5\x83\xe4\xf0\x81\xec\x00\x02\x00\x00\x0f\xae\x04\x24")
    for slot in reversed(imports):c.emit(b"\xff\x35"+u32(slot) if slot is not None else b"\x6a\x00")
    c.emit(b"\x68"+u32(state)+b"\xe8"+_rel32(cave+len(c.data)+5,entry)+b"\x83\xc4\x10")
    c.emit(b"\x0f\xae\x0c\x24\x89\xec\xc7\x05"+u32(state+4)+bytes(4))
    c.label("done")
    if indirect_slot is None:c.emit(b"\x61\x9d\xe9"+_rel32(cave+len(c.data)+2,target))
    else:c.emit(b"\x61\x9d\xff\x25"+u32(indirect_slot))
    wrapper=c.finish()
    if len(wrapper)>WRAP:raise PatchError("Native live wrapper exceeds reservation")
    return wrapper+bytes(WRAP-len(wrapper))+body

def session(parent,cave,state,calls,*,metrics_only=False,analysis=None,add_imports=False,runtime_resolve=False,sub=False):
    pair=reservation(parent)
    if not pair or (not subregion(pair,cave,state) if sub else (cave,state)!=(pair[0].vaddr,pair[1].vaddr)) or (METRICS_BYTES if metrics_only else STATE_BYTES)>pair[1].raw_size:raise PatchError("Native panel requires a larger empty RW reservation")
    if not isinstance(calls,list) or not 1<=len(calls)<=16 or any(type(v)!=int for v in calls) or len(set(calls))!=len(calls):raise PatchError("Invalid native panel hook list")
    target=None;rows=[]
    for call in calls:
        old=parent.read_va(call,5);sec=parent.section_of_va(call)
        if not old or old[0]!=0xe8 or not sec or not sec.executable or not sec.flags&2 or sec in pair:raise PatchError("Invalid native panel presentation call")
        dest=call+5+struct.unpack_from("<i",old,1)[0]
        t=parent.section_of_va(dest)
        if not t or not t.executable or not t.flags&2 or t in pair or (target is not None and target!=dest):raise PatchError("Invalid native panel presentation target")
        target=dest;rows.append((call,old))
    import_recipes=[];effective=parent
    if metrics_only and add_imports:
        effective,import_recipes=telemetry_imports(parent,analysis)
    if runtime_resolve and (not metrics_only or add_imports or slots(parent)[1] is None):raise PatchError("Runtime telemetry resolver requires existing statistics import")
    code=payload(cave,state,target,slots(effective),metrics_only=metrics_only,runtime_resolve=runtime_resolve)
    if not fits(pair,cave,state,len(code),METRICS_BYTES if metrics_only else STATE_BYTES):raise PatchError("Native panel code exceeds RX reservation")
    recs=import_recipes+[Recipe("native-live-code","Headless memory and timing sampler" if metrics_only else "Continuous private overlay panel",cave,bytes(len(code)),code,category="diagnostics")]
    hooks=[]
    for i,(call,old) in enumerate(rows):
        hook=b"\xe8"+_rel32(call,cave)
        recs.append(Recipe(f"native-live-hook-{i}","Redirect reviewed presentation call",call,old,hook,category="diagnostics"));hooks.append((call,hook))
    result=checked_session(parent,recs)
    from .xbe import Xbe
    parsed=Xbe(result.xbe.data)
    if parsed.kernel_imports!=effective.kernel_imports or parsed.thunk_addr!=parent.thunk_addr:raise PatchError("Telemetry import identity differs")
    return result,code,hooks

def decode(raw):
    if len(raw)!=STATE_HEADER:raise PatchError("Incomplete native panel metrics")
    v=struct.unpack("<39I",raw)
    def value(i):return v[i] if v[i]<=999 else None
    return {"presentation_entries":v[0],"panel_updates":v[6],"panel_initialized":v[2]==1,
            "presentation_calls_per_second":value(9),"free_ram_mib":value(10),"total_ram_mib":value(11),
            "minimum_free_ram_mib":value(12),"last_presentation_interval_ms":value(13),
            "history_ms":[n if n<=999 else None for n in v[15:39]],"private_panel_rendered":v[6]>0,
            "visible_pixels_verified":False,"surface_binding_verified":False}

METRICS_BYTES=STATE_HEADER+44
TELEMETRY_ORDINALS=(125,181,103)

def telemetry_imports(parent,analysis):
    """Append only known kernel imports in an isolated, preloaded thunk tail."""
    from .runtime_structure import extend_imports,thunk_end
    missing=[o for o in TELEMETRY_ORDINALS if o not in parent.kernel_imports.values()]
    if not missing:return parent,[]
    if analysis is None or analysis.xbe.sha256()!=parent.sha256():raise PatchError("Telemetry import extension requires exact completed analysis")
    start,count=thunk_end(parent);n=4*(len(missing)+1)
    sec=parent.section_of_va(start)
    if not sec or not sec.flags&2 or parent.section_of_va(start+n-1)!=sec or parent.section_of_va(parent.thunk_addr)!=sec:
        raise PatchError("Telemetry thunk tail is not in one preloaded section")
    # A mixed-permission .rdata section may legitimately start with the
    # loader's thunk array. Permit only this narrow shape, not arbitrary
    # executable padding. Existing thunk addresses must remain intact.
    if sec.executable and (sec.name.casefold()!=".rdata" or parent.thunk_addr!=sec.vaddr):
        raise PatchError("Executable-marked thunk section has ambiguous layout")
    end=start+n
    raw=parent.read_va(start,n)
    if raw!=bytes(n):raise PatchError("Insufficient contiguous zero-filled thunk padding")
    if any(start<=va<end for va in analysis.xrefs) or any(start<=va<end for va in analysis.branch_destinations):raise PatchError("Kernel thunk tail has consumers")
    # Reject even undecoded literal references into the proposed words.
    # This does not prove absence of computed references; hardware testing
    # remains mandatory. Preserve all following nonzero data.
    image=bytes(parent.data)
    for va in range(start,end):
        if struct.pack("<I",va) in image:raise PatchError("Literal reference into proposed thunk extension")
    if any(start<f.va+f.size and f.va<end for f in analysis.funcs.values()):raise PatchError("Thunk extension overlaps a decoded function")
    effective=extend_imports(parent,analysis,TELEMETRY_ORDINALS,reviewed=True)
    return effective,[Recipe("native-telemetry-imports","Append missing telemetry ordinals; original slots retained",start,bytes(n),effective.read_va(start,n),category="diagnostics")]

def decode_metrics(raw):
    if len(raw)!=METRICS_BYTES:raise PatchError("Incomplete headless telemetry record")
    d=decode(raw[:STATE_HEADER]);d.pop("private_panel_rendered",None)
    valid,total,free,minimum,samples,committed,reserved,cache,pool,stack,image=struct.unpack_from("<11I",raw,STATE_HEADER)
    d["metrics_sampled"]=d["panel_updates"]>0
    d["memory_sample_valid"]=bool(valid==1 and samples and 0<total<=65536 and 0<=minimum<=free<=total)
    if d["memory_sample_valid"]:
        d.update(total_physical_pages=total,available_pages=free,minimum_available_pages=minimum,memory_samples=samples,committed_pages=committed,reserved_pages=reserved,cache_pages=cache,pool_pages=pool,stack_pages=stack,image_pages=image)
    return d

def allocator_metrics_session(parent,analysis,cave,state,call,*,add_imports=False,runtime_resolve=False):
    """Independent memory checkpoint at a decoded allocation call.
    Preserve the exact allocator ABI using an indirect tail transfer.
    Presentation rate is NOT meaningful for this probe.
    """
    from .native_allocations import import_at
    from .xbe import Xbe
    pair=reservation(parent)
    if not pair or (cave,state)!=(pair[0].vaddr,pair[1].vaddr) or METRICS_BYTES>pair[1].raw_size:
        raise PatchError("Allocator metrics require dedicated workspace")
    old,slot,ordinal=import_at(parent,analysis,call)
    if parent.section_of_va(call) in pair:raise PatchError("Allocator hook is not original code")
    effective,imports=telemetry_imports(parent,analysis) if add_imports else (parent,[])
    if runtime_resolve and (add_imports or slots(parent)[1] is None):raise PatchError("Missing runtime resolver anchor")
    if not runtime_resolve and not all(v is not None for v in slots(effective)[1:]):raise PatchError("No supported memory statistics import path")
    code=payload(cave,state,0,slots(effective),metrics_only=True,runtime_resolve=runtime_resolve,indirect_slot=slot)
    if len(code)>pair[0].raw_size or parent.read_va(cave,len(code))!=bytes(len(code)) or parent.read_va(state,METRICS_BYTES)!=bytes(METRICS_BYTES):raise PatchError("Allocator metrics workspace unavailable")
    hook=b"\xe8"+_rel32(call,cave)+(b"\x90" if len(old)==6 else b"")
    recs=imports+[Recipe("native-allocator-metrics-code","Sample original memory before allocator",cave,bytes(len(code)),code,category="diagnostics"),
          Recipe("native-allocator-metrics-hook","Tail transfer to exact original allocator",call,old,hook,category="diagnostics")]
    trial=checked_session(parent,recs)
    parsed=Xbe(trial.xbe.data)
    if parsed.kernel_imports!=effective.kernel_imports or parsed.thunk_addr!=parent.thunk_addr:raise PatchError("Allocator metrics imports differ")
    return trial,code,hook

def decode_allocator_metrics(raw):
    value=decode_metrics(raw)
    # Do not promote allocator invocations to frames or presentation timing.
    for key in ("presentation_calls_per_second","last_presentation_interval_ms","history_ms","presentation_entries"):
        if key in value:
            entry=value.pop(key)
            if key=="presentation_entries":value["allocator_entries"]=entry
    value["scope"]="Memory checkpoints before one allocator call; not presentation timing, allocation lifetime or reclaimed memory."
    return value
