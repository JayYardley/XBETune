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

class OptionalLedgerUnavailable(PatchError):
    """Only known optional-ledger preflight blockers permit fallback."""


def compose(path,*,relative_xbe,ini_name,source_sha256,init_call,
            mode="basic",heartbeat=False,ledger=False,helper=None,reviewed=False,
            width=640,height=480,scale=2,origin_x=16,origin_y=16,
            runner=None,stopped=lambda:False,ini_overlay=False,metric_controls=False,mode_controls=False,unified=False,base_sink=None):
    if mode_controls and (not ini_overlay or metric_controls):raise PatchError("Three-mode controls require separate startup ABI")
    if metric_controls and not ini_overlay:raise PatchError("Metric controls need startup INI support")
    if reviewed is not True:raise PatchError("Explicit initialization, presentation ABI and loader review required")
    if mode not in (C.MODES if mode_controls else C.LIMITS) or type(heartbeat)!=bool or type(ledger)!=bool:raise PatchError("Invalid overlay selection")
    requested_mode=mode;live_default=C.MODES.index(mode) if mode_controls else None
    if mode_controls:mode="advanced"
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
    call,old,target,clear,slots=C.identity(x,res,multiple=ini_overlay)
    from .overlay_hooks import presentation_group
    present_group=presentation_group(x,res,multiple=ini_overlay)
    if any(init_call<a+5 and a<init_call+5 for a,_,_ in present_group):raise PatchError("Initialization and presentation hooks overlap")
    allocator=C.allocator_candidate(x,res) if mode=="advanced" else None
    if allocator and init_call<allocator[0]+6 and allocator[0]<init_call+5:
        raise PatchError("Initialization and allocator hooks overlap")
    info=I.inspect(x,relative_xbe,ini_name,"hardware-profile")
    if not info["existing_imports_eligible"]:raise PatchError("; ".join(info["missing_or_ambiguous"]))
    if sum(v==181 for v in x.kernel_imports.values())!=1:raise PatchError("Memory statistics import is ambiguous")
    descriptor=R.encode(info["descriptor"])
    body,_=J.compile_payload(0x11000+256,entry_name="xbt_load_standard_debug_mode" if mode_controls else "xbt_load_standard_debug_metrics" if metric_controls else "xbt_load_standard_debug_overlay" if ini_overlay else "xbt_load_standard_debug_stream")
    runtime_code=256+len(body)
    runtime_data=(((56 if metric_controls else 52 if ini_overlay else 48)+len(descriptor)+15)&~15)+J.PATH_CAPACITY+R.STANDARD_STREAM_SCRATCH
    from .ltcg_overlay_adapter import matches as reviewed_ltcg
    overlay_code=len(C.blob(call,target,clear,*slots,call,origin_x,origin_y,scale,
                             mode=mode,observe_alloc=allocator is not None,heartbeat=heartbeat,observability=ini_overlay,gate_va=0x20030 if ini_overlay else None,metrics_va=0x20034 if metric_controls else None,live_default=live_default,preserve_fp=reviewed_ltcg(x))[0])
    if allocator:
        from .allocation_probe import blob as alloc_blob
        overlay_code+=len(alloc_blob(call,allocator[1],call,allocator[2]))
    overlay_data=len(C.initial_state(origin_x,origin_y,scale,mode,heartbeat=heartbeat,observability=ini_overlay,live_default=live_default))
    parts=[("runtime-code","code",runtime_code),("overlay-code","code",overlay_code),
           ("runtime-data","data",runtime_data),("overlay-data","data",overlay_data)]
    ledger_identity=None
    if ledger:
        from . import surface_lifetime as L, surface_ledger as G
        try:ledger_identity=L.pair(x,res)
        except PatchError as exc:raise OptionalLedgerUnavailable(str(exc)) from exc
        create,release,ct,rt,slot=ledger_identity
        spans=[(init_call,5),(create,5),(release,5)]+[(a,5) for a,_,_ in present_group]
        if allocator:spans.append((allocator[0],6))
        if any(a<b+m and b<a+n for i,(a,n) in enumerate(spans) for b,m in spans[:i]):
            raise OptionalLedgerUnavailable("Ledger and diagnostic hook spans overlap")
        n=len(G.blob(create,ct,create,1,slot))+len(G.blob(create,rt,create,2,slot))
        parts.extend([("ledger-code","code",n),("ledger-data","data",G.SIZE)])
        try:X.shared_plan(parts)
        except PatchError as exc:raise OptionalLedgerUnavailable("Ledger cannot fit shared allocation: "+str(exc)) from exc
    if unified:
        if not mode_controls or ledger:raise PatchError("Unified overlay requires mode controls without separate ledger")
        parts.extend([("unified-code","code",16384),("unified-state","data",8192)])
    workspace,layout,journal=X.shared_workspace(src,parts,helper,runner=runner,stopped=stopped,capacity=65536 if unified else 32768)
    locations={r["name"]:r for r in layout["layout"]["components"]}
    expanded=Xbe(workspace)
    if X.restore(workspace,journal)!=original:raise PatchError("Workspace parent differs")
    def va(name):return locations[name]["va"]
    runtime,m=J.build(expanded,scan(expanded),path=relative_xbe,ini_name=ini_name,
                      call_va=init_call,cave_va=va("runtime-code"),data_va=va("runtime-data"),
                      standard_debug=True,reviewed=True,workspace_journal=journal,ini_overlay=ini_overlay,metric_controls=metric_controls,mode_controls=mode_controls)
    if (m["source_sha256"]!=source_sha256 or m["configuration"]!=info["descriptor"] or
        m["code_bytes"]>runtime_code or m["diagnostic_budget"]["data_bytes"]>runtime_data):
        raise PatchError("Final linked runtime payload or identity differs from placement plan")
    rx=Xbe(runtime);rr=scan(rx)
    if C.identity(rx,rr,multiple=ini_overlay)!=(call,old,target,clear,slots) or presentation_group(rx,rr,multiple=ini_overlay)!=present_group:
        raise PatchError("Runtime initialization changed the reviewed presentation identity")
    if mode=="advanced" and C.allocator_candidate(rx,rr)!=allocator:
        raise PatchError("Runtime initialization changed the reviewed allocator identity")
    recs=C.recipes(rx,rr,call,va("overlay-code"),va("overlay-data"),clear,origin_x,origin_y,scale,
                   C.COLOR_FLAGS,width,height,mode=mode,heartbeat=heartbeat,observability=ini_overlay,gate_va=m.get("overlay_enabled_va"),metrics_va=m.get("overlay_metrics_va"),live_default=live_default)
    for role in ("code","state"):
        matches=[r for r in recs if r.id.endswith("-"+role)]
        name="overlay-code" if role=="code" else "overlay-data"
        if len(matches)!=1 or matches[0].va!=va(name) or len(matches[0].new)>locations[name]["bytes"]:
            raise PatchError("Final overlay exceeds allocated component")
    trial=checked_session(rx,recs);ledger_review=None
    if ledger:
        # Recheck the exact pair after installing the overlay. No fallback
        # to guessed hooks or expansion beyond the shared allocation.
        lx=trial.xbe;lr=scan(lx)
        if L.pair(lx,lr)!=ledger_identity:raise PatchError("Overlay changed reviewed surface pair")
        lr_recs,ledger_review=L.recipes(lx,lr,va("ledger-code"),va("ledger-data"),reviewed=True,continuous=True)
        if len(lr_recs[0].new)>locations["ledger-code"]["bytes"]:
            raise PatchError("Linked ledger exceeds planned code")
        trial=checked_session(lx,lr_recs)
        L.validate(trial.xbe,{**ledger_review,"mode":"surface_ledger"})
        for r in recs:
            if trial.xbe.read_va(r.va,len(r.new))!=r.new:raise PatchError("Ledger changed overlay bytes")
    base_overlay=bytes(trial.xbe.data)
    unified_info=None
    if unified:
        from .unified_diagnostics import build
        from .diagnostic_workspace import rebase_analysis
        combined,_,hooks,components,blockers=build(expanded,rebase_analysis(res,x,expanded),start=(va("unified-code"),va("unified-state")),protected=trial.xbe,overlay_entry=va("overlay-code"),overlay_calls=[v[0] for v in present_group])
        trial=combined
        if base_sink is not None:base_sink.append(base_overlay)
        unified_info={"components":components,"blockers":blockers,"overlay_base_sha256":X.sha(base_overlay),"start":[va("unified-code"),va("unified-state")],"present_calls":[v[0] for v in present_group]}
    final=bytes(trial.xbe.data)
    if (len(final)!=len(workspace) or src.read_bytes()!=original or stopped() or
        trial.xbe.read_va(m["code_va"],m["code_bytes"])!=rx.read_va(m["code_va"],m["code_bytes"]) or
        trial.xbe.read_va(m["call_va"],5)!=rx.read_va(m["call_va"],5) or
        trial.xbe.read_va(va("runtime-data"),runtime_data)!=rx.read_va(va("runtime-data"),runtime_data)):
        raise PatchError("Combined candidate changed reviewed runtime bytes or source")
    m={**m,"patched_sha256":hashlib.sha256(final).hexdigest(),
       "shared_workspace":layout,"combined_overlay":True,"guest_verified":False}
    evidence={"schema":"xbetune-reviewed-composition-v1","source_sha256":source_sha256,
              "storage_sha256":X.sha(workspace),"runtime_only_sha256":X.sha(runtime),
              "patched_sha256":X.sha(final),"mapped_bytes":len(workspace)-len(original),"guest_verified":False,
              **({"unified":unified_info} if unified_info else {}),
              "heartbeat":heartbeat,"mode":mode,"workspace_journal":journal,
              **({"ini_overlay_control":True,"overlay_gate_va":m["overlay_enabled_va"]} if ini_overlay else {}),
              **({"overlay_metrics_va":m["overlay_metrics_va"]} if metric_controls else {}),
              **({"live_default":live_default,"requested_mode":requested_mode} if mode_controls else {}),
              **({"ledger_review":ledger_review} if ledger else {}),
              "overlay_review":{"call":call,"cave":va("overlay-code"),"state":va("overlay-data"),
                    "clear":clear,"width":width,"height":height,"mode":mode,"scale":scale,
                    "origin_x":origin_x,"origin_y":origin_y}}
    return final,m,evidence,workspace,runtime

def initialization_candidate(x,res):
    """A unique linked conventional device-creation lead, never automatic
    proof of initialization order or permission to perform file I/O."""
    from .engine_experiments import direct_target,stack_abi
    names={"Direct3D_CreateDevice","Direct3D_CreateDevice_16","Direct3D_CreateDevice_4"}
    candidates=set()
    for f in res.findings:
        if f.category!="d3d_callsite" or f.data.get("callee") not in names:continue
        if not any(g.category=="resolution_setup" and g.data.get("linked")==f.data["callee"]
                   and any(text.endswith(f"at 0x{f.va:X}") for text in g.evidence)
                   for g in res.findings):continue
        try:
            _,target=direct_target(x,res,f.va)
            sym=res.symbols.get(target)
            if not sym or sym.ltcg or sym.base!=f.data["callee"] or not sym.sig or sym.sig.get("conv")!="stdcall":continue
            stack_abi(res,target,4*len(sym.sig["params"]))
            if any(f.va<v<f.va+5 for v in set(res.xrefs)|set(res.branch_destinations)):continue
            candidates.add(f.va)
        except PatchError:continue
    if len(candidates)!=1:raise PatchError("No unique linked conventional device initialization lead. Keep the clean patch.")
    return next(iter(candidates))

def export_reviewed(path,out,*,mode="basic",heartbeat=False,ledger=False,helper=None,reviewed=False,
                    relative_xbe=None,ini_name="xbetune.ini",hardware=None,progress=lambda t:None,
                    stopped=lambda:False,runner=None,ini_overlay=False,metric_controls=False,mode_controls=False,unified=False):
    """Separate portable research bundle with source, storage-only,
    runtime-only and combined controls. Never replace an active clean test.
    Each runtime-bearing control has its own manifest and INI."""
    import json,shutil,tempfile
    from .diag_overlay_patcher import dimensions,SCHEMA
    from .runtime_readback import load
    if reviewed is not True:raise PatchError("Explicit experimental initialization and overlay review required")
    src=Path(path);out=Path(out)
    if not src.is_file() or src.stat().st_size>256*1024*1024 or out.exists() or out.is_symlink() or not out.parent.is_dir():
        raise PatchError("Choose an isolated new output directory")
    x=Xbe.load(str(src));relative_xbe=relative_xbe or src.name
    progress("Checking for a unique compatible initialization and presentation path…")
    res=Analyzer(x,learn=False,cancel=stopped).run()
    init_call=initialization_candidate(x,res)
    width,height=dimensions(x,res)
    if stopped():raise PatchError("Cancelled")
    progress("Preparing shared diagnostic controls…")
    from .compact_overlay import COMPACT_GEOMETRY
    ox,oy,scale=COMPACT_GEOMETRY
    base_sink=[]
    def build_selected(with_ledger):
        return compose(src,relative_xbe=relative_xbe,ini_name=ini_name,
            source_sha256=x.sha256(),init_call=init_call,mode=mode,heartbeat=heartbeat,ledger=with_ledger,helper=helper,
            reviewed=True,width=width,height=height,scale=scale,origin_x=ox,origin_y=oy,runner=runner,stopped=stopped,ini_overlay=ini_overlay,metric_controls=metric_controls,mode_controls=mode_controls,unified=unified,base_sink=base_sink)
    ledger_note=None
    try:final,m,e,storage,runtime=build_selected(ledger)
    except OptionalLedgerUnavailable as exc:
        if not ledger or stopped():raise
        ledger=False;ledger_note=str(exc)
        progress("Optional surface ledger unavailable; preparing runtime and overlay without it…")
        final,m,e,storage,runtime=build_selected(False)
    e["ledger_requested"]=ledger or ledger_note is not None
    e["ledger_unavailable_reason"]=ledger_note
    if X.restore(storage,e["workspace_journal"])!=bytes(x.data):raise PatchError("Storage rollback differs")
    # Build the entire export privately and publish only after readback.
    with tempfile.TemporaryDirectory(prefix="xbetune-composition-",dir=out.parent) as tmp:
        root=Path(tmp)/"bundle";root.mkdir()
        for name,raw in (("clean",bytes(x.data)),("storage-only",storage)):
            file=root/name/Path(*relative_xbe.split("/"));file.parent.mkdir(parents=True);file.write_bytes(raw)
        runtime_m={k:v for k,v in m.items() if k not in ("shared_workspace","combined_overlay","guest_verified")}
        runtime_m["patched_sha256"]=e["runtime_only_sha256"]
        J.export(root/"runtime-only",runtime,runtime_m,hardware=hardware,enabled=e.get("live_default",1))
        J.export(root/"combined",final,m,hardware=hardware,enabled=e.get("live_default",1))
        if e.get("unified"):
            base=base_sink[0]
            J.export(root/"overlay-control",base,{**m,"patched_sha256":e["unified"]["overlay_base_sha256"]},hardware=hardware,enabled=e.get("live_default",1))
            load(root/"overlay-control/runtime-probe.json")
        for name,expected in (("runtime-only",e["runtime_only_sha256"]),("combined",e["patched_sha256"])):
            manifest,_,_=load(root/name/"runtime-probe.json")
            if manifest["patched_sha256"]!=expected:raise PatchError("Runtime control readback differs")
        if (heartbeat or ini_overlay) and not e.get("unified"):
            exe=root/"combined"/Path(*relative_xbe.split("/"))
            # The immediate overlay parent is the runtime-only control.
            local={"schema":SCHEMA,"source_sha256":e["runtime_only_sha256"],
                   "patched_sha256":e["patched_sha256"],"overlay_review":e["overlay_review"],
                   **({"heartbeat_review":e["overlay_review"],"heartbeat_reviewed":True} if heartbeat else {}),
                   **({"overlay_observability":True,"overlay_gate_va":e["overlay_gate_va"]} if ini_overlay else {}),
                   **({"overlay_metrics_va":e["overlay_metrics_va"]} if metric_controls else {}),
                   **({"live_default":e["live_default"]} if mode_controls else {}),"mode":e["mode"],"runtime_manifest_up":relative_xbe.count("/"),**({"ledger_review":e["ledger_review"]} if ledger else {})}
            Path(str(exe)+".xbetune-overlay-tool.json").write_text(json.dumps(local,indent=2),encoding="utf-8")
        if ledger:
            from .stage_probe import descriptor
            exe=root/"combined"/Path(*relative_xbe.split("/"));d=e["ledger_review"]
            probe=descriptor(x,Xbe(final),exe.name,d["call"],d["cave"],d["storage"],"surface_ledger",pair_info=d)
            Path(str(exe)+".xbetune-probe.json").write_text(json.dumps(probe,indent=2),encoding="utf-8")
        (root/"composition.json").write_text(json.dumps(e,indent=2),encoding="utf-8")
        for name,expected in (("clean",e["source_sha256"]),("storage-only",e["storage_sha256"]),
                              ("runtime-only",e["runtime_only_sha256"]),("combined",e["patched_sha256"])):
            if Xbe.load(str(root/name/Path(*relative_xbe.split("/")))).sha256()!=expected:
                raise PatchError("Control executable readback differs")
        if stopped() or Xbe.load(str(src)).sha256()!=x.sha256() or out.exists():raise PatchError("Cancelled or source/output changed")
        # Copy only the actual guest files into a deployable tree. Keep all
        # host metadata and isolation controls in the original bundle.
        d=m["configuration"];rel=Path(*d["path"].split("/"));ini=Path(d["ini_name"])
        transfer=root/"copy-to-xbox";transfer.mkdir()
        dest=transfer/rel;dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(root/"combined"/rel,dest)
        shutil.copyfile(root/"combined"/ini,transfer/ini)
        if hashlib.sha256(dest.read_bytes()).hexdigest()!=e["patched_sha256"] or (transfer/ini).read_bytes()!=(root/"combined"/ini).read_bytes():raise PatchError("Xbox transfer readback differs")
        # Reserve destination without overwriting another directory.
        out.mkdir()
        try:
            for child in root.iterdir():shutil.move(str(child),str(out/child.name))
        except BaseException:
            shutil.rmtree(out);raise
    return {"schema":"xbetune-shared-diagnostics-export-v1","output_directory":str(out),"transfer_directory":str(out/"copy-to-xbox"),
            "source_sha256":e["source_sha256"],"patched_sha256":e["patched_sha256"],
            "mapped_bytes":e["mapped_bytes"],"unified":e.get("unified"),"mode":mode,"heartbeat":heartbeat,"ledger":ledger,"guest_verified":False,
            "ledger_unavailable_reason":ledger_note,"ini_overlay_control":ini_overlay,"metric_controls":metric_controls,"mode_controls":mode_controls,
            "controls":["clean","storage-only","runtime-only","combined"]}
