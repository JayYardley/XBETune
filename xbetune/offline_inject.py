"""Reviewed, bounded offline graphics startup hooks in an empty RX/RW reservation.

Only conventional named stdcall creation/reset sites with checked cleanup.
No arbitrary LTCG calling conventions, no new imports, no dynamic address
probing, no hooks in a draw/present loop. Existing game and kernel behavior
must be preserved. Runtime IRQL check does not establish all I/O safety;
explicit passive initialization review is required before writing a build.
"""
import struct
from .patch import Recipe,PatchError
from .runtime_graphics import Code,u32,_rel32,checked_session
from .offline_trace import ORDINALS
from .workspace_reuse import reservation,fits
from .engine_experiments import direct_target,stack_abi
from .symbols import SIGS

APIS=("Direct3D_CreateDevice","D3DDevice_Reset")
SLOT_ORDER=("NtCreateFile","NtWriteFile","NtFlushBuffersFile","NtClose","KeGetCurrentIrql")
ROW_OFFSET=256
ROW_STRIDE=64
PAYLOAD_OFFSET=4096

def import_slots(x):
    slots={}
    for ordinal,name in ORDINALS.items():
        rows=[a for a,o in x.kernel_imports.items() if o==ordinal]
        if len(rows)!=1:raise PatchError("Offline trace requires unique existing "+name+" import")
        va=rows[0];sec=x.section_of_va(va)
        if not sec or not sec.flags&2 or x.read_va(va,4)!=u32(ordinal|0x80000000):
            raise PatchError("Offline trace import slot differs: "+name)
        slots[name]=va
    return [slots[k] for k in SLOT_ORDER]

def discover(x,res):
    """Return eligible ABI sites, not a proof of passive-level disk I/O."""
    rows=[]
    for fn,f in getattr(res,"funcs",{}).items():
        for call,target in getattr(f,"calls",()):
            sym=getattr(res,"symbols",{}).get(target)
            if not sym or sym.ltcg or sym.base not in APIS:continue
            sig=SIGS.get(sym.base)
            if not sig or sig.get("conv")!="stdcall" or sym.sig!=sig:continue
            argc=len(sig.get("params",()))
            if not 1<=argc<=6:continue
            try:
                old,dest=direct_target(x,res,call)
                if dest!=target:continue
                stack_abi(res,target,argc*4)
                if any(call<v<call+5 for v in set(res.xrefs)|set(res.branch_destinations)):continue
            except (PatchError,ValueError,KeyError,AttributeError):continue
            rows.append({"call_va":call,"target_va":target,"function_va":fn,"api":sym.base,
                         "argc":argc,"expected":old.hex(),"return_type":"HRESULT",
                         "passive_io_review_required":True})
            if len(rows)>19:return []
    return sorted(rows,key=lambda v:v["call_va"])

def hook(va,target,logger,config,row,slots,index,argc):
    if not 1<=argc<=6 or len(slots)!=5 or not 0<=index<19:raise PatchError("Offline hook ABI exceeds bound")
    c=Code(va)
    def emit(raw):c.emit(raw)
    def call(dest):emit(b"\xe8"+_rel32(va+len(c.data),dest))
    def jump(dest):emit(b"\xe9"+_rel32(va+len(c.data),dest))
    def store(at,value):emit(b"\xc7\x05"+u32(at)+u32(value))
    def log(phase):
        # Save x87, MMX and SSE independently of the interrupted routine.
        # EBP is already saved by PUSHAD and must survive the C cdecl call.
        emit(b"\x89\xe5\x83\xe4\xf0\x81\xec\x00\x02\x00\x00\x0f\xae\x04\x24\xfc")
        for i,slot in enumerate(slots):
            emit(b"\xa1"+u32(slot)+b"\xa3"+u32(config+16+i*4))
        for v in (row,phase,index,config):emit(b"\x68"+u32(v))
        call(logger)
        emit(b"\x83\xc4\x10\x0f\xae\x0c\x24\x89\xec")
    # Admit only the first invocation of each site; recursive or concurrent
    # invocations tail-call the untouched callee. Per-site row never reused.
    emit(b"\x9c\x60\x31\xc0\xb9\x01\x00\x00\x00\xf0\x0f\xb1\x0d"+u32(row+36))
    c.jump(b"\x0f\x85","busy")
    store(row,1)
    for i in range(argc):
        emit(b"\x8b\x44\x24"+bytes([40+4*i])+b"\xa3"+u32(row+12+i*4))
    log(0)
    emit(b"\x61\x9d")
    # Copy the exact conventional stack arguments in reverse order. The
    # original callee consumes the copies; our RET consumes the originals.
    for _ in range(argc):emit(b"\xff\x74\x24"+bytes([argc*4]))
    call(target)
    emit(b"\x9c\x60\x8b\x44\x24\x1c\xa3"+u32(row+8))
    store(row+4,1)
    log(1)
    emit(b"\x61\x9d\xc2"+struct.pack("<H",argc*4))
    c.label("busy")
    emit(b"\x61\x9d")
    jump(target)
    return c.finish()

def build(parent,res,call_vas,*,reviewed=False,variant,source=None):
    """Return isolated session and manifest; caller owns export and rollback.
    Refuse occupied workspace, absent imports, ambiguous ABI or stale sites.
    """
    if reviewed is not True:raise PatchError("Offline startup hook requires passive I/O review")
    if type(variant)!=int or not 1<=variant<=0xffffffff:raise PatchError("Invalid trace variant")
    if not isinstance(call_vas,(tuple,list)) or not 1<=len(call_vas)<=19 or any(type(v)!=int for v in call_vas) or len(set(call_vas))!=len(call_vas):
        raise PatchError("Invalid offline trace site list")
    pair=reservation(parent)
    if not pair:raise PatchError("Offline trace requires empty RX/RW workspace")
    code,data=pair;cave,state=code.vaddr,data.vaddr
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=parent.sha256():raise PatchError("Offline hook analysis identity differs")
    slots=import_slots(parent)
    known={v["call_va"]:v for v in discover(parent,res)}
    if any(v not in known for v in call_vas):raise PatchError("Offline hook site not independently reconstructed")
    from .runtime_inject import compile_payload
    payload,entry=compile_payload(cave+PAYLOAD_OFFSET,source=source,entry_name="xbt_offline_event")
    # A variant-specific dedicated file on E:, no dependency on FTP/XBDM
    # during title execution; never writes ordinary game assets.
    name=f"XBT-{variant:08X}.BIN"
    path=("\\Device\\Harddisk0\\Partition1\\"+name).encode("ascii")+b"\0"
    config=bytearray(ROW_OFFSET+ROW_STRIDE*len(call_vas))
    struct.pack_into("<I",config,12,variant)
    struct.pack_into("<I",config,36,state+64)
    config[64:64+len(path)]=path
    blob=bytearray(PAYLOAD_OFFSET);offset=0;recs=[];sites=[]
    for i,call in enumerate(call_vas):
        site=known[call];row=state+ROW_OFFSET+i*ROW_STRIDE
        stub=hook(cave+offset,site["target_va"],entry,state,row,slots,i,site["argc"])
        if offset+len(stub)>PAYLOAD_OFFSET:raise PatchError("Offline trampoline budget exhausted")
        blob[offset:offset+len(stub)]=stub
        recs.append(Recipe("offline-hook-"+str(i),"Offline startup observation",call,bytes.fromhex(site["expected"]),
                          b"\xe8"+_rel32(call,cave+offset),category="diagnostics"))
        sites.append({**site,"index":i,"label":site["api"],"hook_va":cave+offset})
        offset=(offset+len(stub)+15)&~15
    blob.extend(payload)
    if not fits(pair,cave,state,len(blob),len(config)):raise PatchError("Offline trace workspace too small")
    recs.extend([Recipe("offline-code","Bounded offline trace code",cave,bytes(len(blob)),bytes(blob),category="diagnostics"),
                 Recipe("offline-state","Offline trace state and path",state,bytes(len(config)),bytes(config),category="diagnostics")])
    session=checked_session(parent,recs)
    manifest={"schema":"xbetune-offline-trace-manifest-v1","parent_sha256":parent.sha256(),
              "patched_sha256":session.xbe.sha256(),"variant":variant,"filename":name,"sites":sites,
              "scope":"reviewed conventional startup calls","hardware_verified":False}
    return session,manifest
