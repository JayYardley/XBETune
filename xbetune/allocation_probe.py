"""Observe exact pool/contiguous-memory imports; never modify request parameters.

Counters are independent snapshots, not a thread-consistent allocation log.
The caller must explicitly verify unused runtime storage before export.
"""
import struct
from .runtime_graphics import Code,u32,_space,_rel32
from .engine_experiments import storage_check
from .patch import Recipe,PatchError

ORDINAL_ARGS={14:1,15:2,165:1,166:5}
SAMPLE_BYTES=16

def blob(cave,slot,storage,ordinal):
    n=ORDINAL_ARGS.get(ordinal)
    if n is None:raise PatchError("Unsupported allocation import")
    c=Code(cave)
    # Save incoming flags and EAX while logging request size.
    c.emit(b"\x9c\x50\xf0\xff\x05"+u32(storage))
    c.emit(b"\x8b\x44\x24\x0c\xa3"+u32(storage+4)+b"\x58\x9d")
    # Copy the original args in reverse order. ESP moves by four each push,
    # so the same displacement addresses the next original argument.
    for _ in range(n):c.emit(b"\xff\x74\x24"+bytes([4*n]))
    c.emit(b"\xff\x15"+u32(slot))
    # Preserve returned pointer in EAX and callee flags, count null results.
    c.emit(b"\x9c\xf0\xff\x05"+u32(storage+8)+b"\x85\xc0")
    c.jump(b"\x0f\x85","done")
    c.emit(b"\xf0\xff\x05"+u32(storage+12))
    c.label("done")
    c.emit(b"\x9d\xc2"+struct.pack("<H",4*n))
    return c.finish()

def import_at(xbe,analysis,call):
    old=_space(xbe,call,6,executable=True)
    if old[:2]!=b"\xff\x15" or not any(a==call and n==6 and m=="call" for a,n,m,_ in analysis.disasm_function(call)):
        raise PatchError("Not a decoded absolute indirect CALL")
    slot=struct.unpack_from("<I",old,2)[0]
    ordinal=xbe.kernel_imports.get(slot)
    if ordinal not in ORDINAL_ARGS:raise PatchError("Not a supported pool or contiguous-memory import")
    if any(call<v<call+6 for v in analysis.branch_destinations):raise PatchError("Interior branch target")
    return old,slot,ordinal

def recipes(xbe,analysis,call,cave,storage):
    old,slot,ordinal=import_at(xbe,analysis,call)
    if storage%4:raise PatchError("Unaligned counter storage")
    payload=blob(cave,slot,storage,ordinal)
    padding=storage_check(xbe,analysis,cave,len(payload),exec=True)
    before=storage_check(xbe,analysis,storage,SAMPLE_BYTES,write=True)
    spans=[(call,6),(cave,len(payload)),(storage,SAMPLE_BYTES),(slot,4)]
    for i,(a,n) in enumerate(spans):
        if any(a<b+m and b<a+n for b,m in spans[i+1:]):raise PatchError("Overlapping probe spans")
    key=f"allocation-probe-{call:x}"
    # Storage is already zero. Do not emit a no-op recipe.
    return [Recipe(key+"-code","Allocation observation wrapper",cave,padding,payload,category="allocation probe",group=key,depends_on=[key+"-hook"]),
            Recipe(key+"-hook","Redirect exact allocator import",call,old,b"\xe8"+_rel32(call,cave)+b"\x90",category="allocation probe",group=key,depends_on=[key+"-code"])]

def suggestions(result,limit=12):
    from .engine_discovery import PlacementIndex
    from .allocation_inventory import inventory
    idx=PlacementIndex(result);out=[]
    labels={"surface_link":"linked surface lead","graphics_context":"graphics context only","contiguous_unclassified":"ownership unknown","pool_unclassified":"pool ownership unknown"}
    leads,_=inventory(result.xbe,result)
    for lead in leads:
        call,ordinal=lead.call,lead.ordinal
        if ordinal not in ORDINAL_ARGS:continue
        try:_,slot,ordinal=import_at(result.xbe,result,call)
        except PatchError:continue
        n=len(blob(call,slot,call,ordinal));avoid=[(call,call+6),(slot,slot+4)]
        for cave in idx.find(n,executable=True,exclude=avoid,limit=3):
            data=idx.find(SAMPLE_BYTES,writable=True,exclude=avoid+[(cave,cave+n)],limit=1)
            if not data:continue
            try:recipes(result.xbe,result,call,cave,data[0])
            except PatchError:continue
            out.append(("allocation",f"Kernel ordinal {ordinal} — {labels[lead.context]}",call,cave,data[0]));break
        if len(out)>=limit:return out
    return out

def validate(x,d):
    from .xbdm_reader import DebugError
    call,cave,storage=(d[k] for k in ("call","cave","storage"))
    hook=x.read_va(call,6)
    if not hook or hook[:1]!=b"\xe8" or hook[-1:]!=b"\x90" or call+5+struct.unpack_from("<i",hook,1)[0]!=cave:
        raise DebugError("Invalid allocation probe hook")
    slot=d.get("slot");ordinal=d.get("ordinal")
    if type(slot)!=int or ordinal not in ORDINAL_ARGS or x.kernel_imports.get(slot)!=ordinal:
        raise DebugError("Invalid allocator thunk identity")
    stub=blob(cave,slot,storage,ordinal)
    if x.read_va(cave,len(stub))!=stub or x.read_va(storage,SAMPLE_BYTES)!=bytes(SAMPLE_BYTES):
        raise DebugError("Allocation probe bytes do not match")
    spans=[(call,len(hook),True),(cave,len(stub),True),(storage,SAMPLE_BYTES,False)]
    for va,n,code in spans:
        sec=x.section_of_va(va)
        if not sec or va+n>sec.vaddr+min(sec.vsize,sec.raw_size) or (not sec.executable if code else not sec.writable):
            raise DebugError("Invalid allocation probe section")
    for i,(va,n,_) in enumerate(spans):
        if any(va<b+m and b<va+n for b,m,_ in spans[i+1:]):raise DebugError("Overlapping probe sections")
    return hook,stub
