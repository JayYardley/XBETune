"""Reviewed two-hook shared workspace experiment.

Compose passive standard diagnostics and a compact overlay in one strict
32 KiB RX/RW allocation. No automatic retail hook approval. The original
source, storage-only control, runtime-only control and combined candidate
are distinct local artifacts. A verified packaged i386 payload (or Linux development linker) and trusted
Xploder helper are required. Reviewed hook selection is still mandatory.
"""
import hashlib
from pathlib import Path
from . import compact_overlay as C, runtime_inject as J, runtime_config as R
from . import runtime_io as I, xploder_adapter as X
from .analysis import Analyzer
from .xbe import Xbe
from .patch import PatchError
from .runtime_graphics import checked_session

def compose(path,*,relative_xbe,ini_name,source_sha256,init_call,
            mode="basic",heartbeat=False,helper=None,reviewed=False,
            width=640,height=480,scale=2,origin_x=16,origin_y=16,
            runner=None,stopped=lambda:False):
    if reviewed is not True:raise PatchError("Explicit initialization, presentation ABI and loader review required")
    if mode not in C.LIMITS or type(heartbeat)!=bool:raise PatchError("Invalid overlay selection")
    src=Path(path)
    if not src.is_file() or src.stat().st_size>256*1024*1024:raise PatchError("Invalid local executable")
    original=src.read_bytes();x=Xbe(original)
    if x.sha256()!=source_sha256:raise PatchError("Source revision changed")
    def scan(x):
        if stopped():raise PatchError("Cancelled")
        result=Analyzer(x,learn=False,cancel=stopped).run()
        if stopped():raise PatchError("Cancelled")
        return result
    res=scan(x)
    from .engine_experiments import direct_target
    direct_target(x,res,init_call)
    from .diag_overlay_patcher import dimensions
    if dimensions(x,res)!=(width,height):raise PatchError("Reviewed backbuffer dimensions differ")
    call,old,target,clear,slots=C.identity(x,res)
    if init_call<call+5 and call<init_call+5:raise PatchError("Initialization and presentation hooks overlap")
    allocator=C.allocator_candidate(x,res) if mode=="advanced" else None
    if allocator and init_call<allocator[0]+6 and allocator[0]<init_call+5:
        raise PatchError("Initialization and allocator hooks overlap")
    info=I.inspect(x,relative_xbe,ini_name,"hardware-profile")
    if not info["existing_imports_eligible"]:raise PatchError("; ".join(info["missing_or_ambiguous"]))
    if sum(v==181 for v in x.kernel_imports.values())!=1:raise PatchError("Memory statistics import is ambiguous")
    descriptor=R.encode(info["descriptor"])
    body,_=J.compile_payload(0x11000+256,entry_name="xbt_load_standard_debug_stream")
    runtime_code=256+len(body)
    runtime_data=((48+len(descriptor)+15)&~15)+J.PATH_CAPACITY+R.STANDARD_STREAM_SCRATCH
    overlay_code=len(C.blob(call,target,clear,*slots,call,origin_x,origin_y,scale,
                             mode=mode,observe_alloc=allocator is not None,heartbeat=heartbeat)[0])
    if allocator:
        from .allocation_probe import blob as alloc_blob
        overlay_code+=len(alloc_blob(call,allocator[1],call,allocator[2]))
    overlay_data=len(C.initial_state(origin_x,origin_y,scale,mode,heartbeat=heartbeat))
    parts=[("runtime-code","code",runtime_code),("overlay-code","code",overlay_code),
           ("runtime-data","data",runtime_data),("overlay-data","data",overlay_data)]
    workspace,layout,journal=X.shared_workspace(src,parts,helper,runner=runner,stopped=stopped)
    locations={r["name"]:r for r in layout["layout"]["components"]}
    expanded=Xbe(workspace)
    if X.restore(workspace,journal)!=original:raise PatchError("Workspace parent differs")
    def va(name):return locations[name]["va"]
    runtime,m=J.build(expanded,scan(expanded),path=relative_xbe,ini_name=ini_name,
                      call_va=init_call,cave_va=va("runtime-code"),data_va=va("runtime-data"),
                      standard_debug=True,reviewed=True,workspace_journal=journal)
    if (m["source_sha256"]!=source_sha256 or m["configuration"]!=info["descriptor"] or
        m["code_bytes"]>runtime_code or m["diagnostic_budget"]["data_bytes"]>runtime_data):
        raise PatchError("Final linked runtime payload or identity differs from placement plan")
    rx=Xbe(runtime);rr=scan(rx)
    if C.identity(rx,rr)!=(call,old,target,clear,slots):
        raise PatchError("Runtime initialization changed the reviewed presentation identity")
    if mode=="advanced" and C.allocator_candidate(rx,rr)!=allocator:
        raise PatchError("Runtime initialization changed the reviewed allocator identity")
    recs=C.recipes(rx,rr,call,va("overlay-code"),va("overlay-data"),clear,origin_x,origin_y,scale,
                   C.COLOR_FLAGS,width,height,mode=mode,heartbeat=heartbeat)
    for role in ("code","state"):
        matches=[r for r in recs if r.id.endswith("-"+role)]
        name="overlay-code" if role=="code" else "overlay-data"
        if len(matches)!=1 or matches[0].va!=va(name) or len(matches[0].new)>locations[name]["bytes"]:
            raise PatchError("Final overlay exceeds allocated component")
    trial=checked_session(rx,recs);final=bytes(trial.xbe.data)
    if (len(final)!=len(workspace) or src.read_bytes()!=original or stopped() or
        trial.xbe.read_va(m["code_va"],m["code_bytes"])!=rx.read_va(m["code_va"],m["code_bytes"]) or
        trial.xbe.read_va(m["call_va"],5)!=rx.read_va(m["call_va"],5) or
        trial.xbe.read_va(va("runtime-data"),runtime_data)!=rx.read_va(va("runtime-data"),runtime_data)):
        raise PatchError("Combined candidate changed reviewed runtime bytes or source")
    m={**m,"patched_sha256":hashlib.sha256(final).hexdigest(),
       "shared_workspace":layout,"combined_overlay":True,"guest_verified":False}
    evidence={"schema":"xbetune-reviewed-composition-v1","source_sha256":source_sha256,
              "storage_sha256":X.sha(workspace),"runtime_only_sha256":X.sha(runtime),
              "patched_sha256":X.sha(final),"mapped_bytes":32768,"guest_verified":False,
              "heartbeat":heartbeat,"mode":mode,"workspace_journal":journal,
              "overlay_review":{"call":call,"cave":va("overlay-code"),"state":va("overlay-data"),
                    "clear":clear,"width":width,"height":height,"mode":mode,"scale":scale,
                    "origin_x":origin_x,"origin_y":origin_y}}
    return final,m,evidence,workspace,runtime
