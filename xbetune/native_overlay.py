"""Native CPU overlay backend and independently bounded guest self-test.

The renderer is real freestanding i386 code. The retail integration here
only exercises private scratch memory, never guesses a display pointer.
Surface contracts are discovered as leads, not automatically authorized.
"""
import json,struct,shutil,tempfile
from pathlib import Path
from .patch import PatchError,Recipe
from .runtime_graphics import Code,u32,_rel32,checked_session
from .runtime_inject import compile_payload
from .engine_experiments import direct_target,storage_check
from .analysis import Analyzer
from .overlay_hooks import presentation_group
from .diagnostic_workspace import allocate,rebase_analysis
from .workspace_reuse import reservation,verified_parent,describe
from . import diag_overlay_patcher as D
from .revision import DEVELOPMENT_REVISION

SCRATCH=4096
STATE_BYTES=16+SCRATCH
WRAPPER_BYTES=256
SCHEMA="xbetune-native-overlay-selftest-v1"

def readiness(res):
    from .graphics_contracts import inventory
    names=("D3DDevice_GetBackBuffer","D3DDevice_GetBackBuffer2","D3DSurface_GetDesc",
           "D3DSurface_LockRect","D3DSurface_UnlockRect","D3DResource_BlockUntilNotBusy",
           "D3DDevice_BlockUntilIdle","D3DResource_Release","D3DDevice_SetRenderTarget")
    rows={name:[] for name in names}
    for va,s in getattr(res,"symbols",{}).items():
        name=getattr(s,"base",None)
        if name in rows:rows[name].append({"va":va,"ltcg":bool(getattr(s,"ltcg",False)),"calling_convention":(getattr(s,"sig",None) or {}).get("conv")})
    return {"api_leads":rows,"graphics_contracts":inventory(res),
            "surface_binding_verified":False,"synchronization_verified":False,
            "blocker":"A synchronized CPU-writable linear presentation surface is not yet verified. No retail framebuffer writes are authorized."}

def payload(cave,state,target):
    body,entry=compile_payload(cave+WRAPPER_BYTES,entry_name="xbt_native_overlay_selftest")
    c=Code(cave)
    # Preserve original flags and registers; only the first acquired call
    # runs the test. Counter increment does not change original arguments.
    c.emit(b"\x9c\x60\xfc\xf0\xff\x05"+u32(state))
    c.emit(b"\x31\xc0\xba\x01\x00\x00\x00\xf0\x0f\xb1\x15"+u32(state+4))
    c.jump(b"\x0f\x85","done")
    # Preserve x87/MMX/SSE across the compiler-generated body, using the
    # same 16-byte aligned FXSAVE contract as the existing INI trampoline.
    c.emit(b"\x89\xe5\x83\xe4\xf0\x81\xec\x00\x02\x00\x00\x0f\xae\x04\x24")
    # cdecl selftest(scratch,capacity,result) -> EAX, caller cleans stack.
    c.emit(b"\x68"+u32(state+12)+b"\x68"+u32(SCRATCH)+b"\x68"+u32(state+16))
    c.emit(b"\xe8"+_rel32(cave+len(c.data),entry)+b"\x83\xc4\x0c\xa3"+u32(state+8))
    c.emit(b"\x0f\xae\x0c\x24\x89\xec")
    c.emit(b"\xc7\x05"+u32(state+4)+u32(2))
    c.label("done");c.emit(b"\x61\x9d\xe9"+_rel32(cave+len(c.data)+2,target))
    wrapper=c.finish()
    if len(wrapper)>WRAPPER_BYTES:raise PatchError("Native self-test wrapper exceeds reservation")
    return wrapper+bytes(WRAPPER_BYTES-len(wrapper))+body

def prepare(path,root,*,unified=False,helper=None,progress=lambda t:None,stopped=lambda:False,analysis_cache=None):
    from . import native_bootstrap as B
    from .analysis import ScanCancelled
    path=Path(path);root=Path(root)
    if not root.is_dir():raise PatchError("Choose an existing output folder")
    selected=D.read_xbe(path);original=selected
    existing=verified_parent(path,selected)
    if existing:original,journal=existing
    if D.metadata(path,selected):raise PatchError("Select an uninstrumented XBE")
    if stopped():raise PatchError("Cancelled")
    report={"schema":SCHEMA,"revision":DEVELOPMENT_REVISION,"title":original.cert.title_name if original.cert else "Unknown title",
            "source_sha256":original.sha256(),"status":"surface_binding_unverified","native_renderer":"self_contained_i386",
            "notes":["Test storage-only first, then the loader-entry candidate. Neither changes the game's visible rendering.",
                     "The loader-entry test requires no graphics symbols or game call-site discovery. AV probes observe mode requests, not framebuffer ownership.",
                     "Presentation self-tests render only into private workspace memory. No HD, FOV or frame-limit changes."]}
    folder=Path(tempfile.mkdtemp(prefix="xbetune-native-overlay-",dir=root))
    try:
        controls=[]
        # Always prepare SDK-independent startup, even if the analysis or
        # compiled raster bundle is unavailable. Reserve enough space for
        # the future renderer, not just the 14-byte loader stub.
        progress("Preparing SDK-independent XBE bootstrap workspace…")
        try:size=max(4096,len(payload(0x40000,0x50000,original.entry_point)))
        except PatchError as exc:
            size=4096;report["raster_bundle_blocker"]=str(exc)
        from . import native_live as L
        try:
            live_size=len(L.payload(0x40000,0x50000,original.entry_point,L.slots(original)))
            from .xploder_adapter import shared_plan
            shared_plan([("native-renderer","code",max(size,live_size)),("native-state","data",L.STATE_BYTES)])
            size=max(size,live_size);data_size=L.STATE_BYTES
            if L.slots(original)[1] is not None:
                size=max(size,len(L.payload(0x40000,0x50000,original.entry_point,L.slots(original),metrics_only=True,runtime_resolve=True)))
        except (PatchError,ValueError) as exc:
            data_size=STATE_BYTES;report["native_panel_blocker"]=str(exc)
        if existing:
            parent=selected;pair=reservation(parent)
            if min(pair[0].raw_size,pair[1].raw_size)<4096 or STATE_BYTES>pair[1].raw_size:raise PatchError("Existing workspace too small for native raster self-test")
            cave,state=pair[0].vaddr,pair[1].vaddr
        else:
            parts=[("native-renderer","code",max(size,24576) if unified else size),("native-state","data",data_size)]
            try:parent,e,journal=allocate(path,original,parts,helper,stopped=stopped,capacity=65536 if unified else 32768)
            except PatchError:
                if not unified or stopped():raise
                parent,e,journal=allocate(path,original,[("native-renderer","code",size),("native-state","data",data_size)],helper,stopped=stopped)
            loc={v["name"]:v["va"] for v in e["layout"]["components"]}
            cave,state=loc["native-renderer"],loc["native-state"]
        report["workspace"]=describe(parent,reservation(parent))
        storage=folder/"storage-only.xbe";storage.write_bytes(parent.data)
        (folder/"storage-only.xbe.xbetune-patch.json").write_text(json.dumps(journal,indent=2),encoding="utf-8")
        controls.append({"file":storage.name,"sha256":parent.sha256(),"kind":"storage_only"})
        def export(trial,code,name,call,kind,**extra):
            if stopped():raise PatchError("Cancelled")
            out=folder/name;out.write_bytes(trial.xbe.data)
            meta={"schema":SCHEMA,"source_sha256":parent.sha256(),"patched_sha256":trial.xbe.sha256(),"file":out.name,
                  "call_va":call,"code_va":cave,"state_va":state,"state_bytes":STATE_BYTES,"code_bytes":len(code),"kind":kind,"visible_overlay":False,**extra}
            (folder/(out.name+".xbetune-native.json")).write_text(json.dumps(meta,indent=2),encoding="utf-8")
            (folder/(out.name+".xbetune-patch.json")).write_text(json.dumps(trial.journal(),indent=2),encoding="utf-8")
            controls.append(meta)
        try:
            trial,code=B.entry_session(parent,cave,state)
            export(trial,code,"native-selftest-entry.xbe",parent.base+B.ENTRY_OFF,"loader_entry")
        except PatchError as exc:report["bootstrap_blocker"]=str(exc)
        # Scan only after independent loader preparation. A scanner failure
        # no longer suppresses the bootstrap output.
        progress("Discovering display-mode and presentation contracts…")
        try:
            from .session_analysis import reuse_or_scan
            res=reuse_or_scan(original,analysis_cache,lambda:Analyzer(original,learn=False,cancel=stopped,progress=lambda s,f:progress(s)).run(),progress,stopped)
            r=rebase_analysis(res,original,parent)
            report["surface"]=readiness(res)
        except ScanCancelled:raise
        except (PatchError,ValueError,RuntimeError) as exc:
            report["analysis_blocker"]=str(exc);r=res=None
        if stopped():raise PatchError("Cancelled")
        if res is not None:
            try:
                av=B.av_sites(original,res)
                report["display_mode_sites"]=len(av)
                for i,(call,old,slot) in enumerate(av,1):
                    trial,code,hook=B.av_session(parent,call,cave,state)
                    export(trial,code,f"native-selftest-av-{i:02d}.xbe",call,"display_mode_observation")
                    entry,entry_code,_=B.av_entry_session(parent,call,cave,state)
                    export(entry,entry_code,f"native-selftest-av-entry-{i:02d}.xbe",call,"display_mode_entry_observation")
            except PatchError as exc:report["display_mode_blocker"]=str(exc)
            try:group=presentation_group(original,res,multiple=True)
            except PatchError as exc:
                report["hook_blocker"]=str(exc);group=()
            if "raster_bundle_blocker" not in report:
                for i,(call,expected,target) in enumerate(group,1):
                    try:
                        old,actual=direct_target(parent,r,call)
                        if old!=expected or actual!=target:raise PatchError("Presentation call changed")
                        code=payload(cave,state,target)
                        if len(code)>reservation(parent)[0].raw_size:raise PatchError("Native payload size exceeds reserved code")
                        recs=[Recipe("native-selftest-code","Native raster self-test",cave,storage_check(parent,r,cave,len(code),exec=True),code,category="diagnostics"),
                              Recipe("native-selftest-hook","Redirect one reviewed presentation call",call,old,b"\xe8"+_rel32(call,cave),category="diagnostics")]
                        storage_check(parent,r,state,STATE_BYTES,write=True)
                        trial=checked_session(parent,recs)
                        export(trial,code,f"native-selftest-{i:02d}.xbe",call,"private_scratch_selftest",expected_changed_pixels=144)
                    except PatchError as exc:report.setdefault("presentation_blockers",[]).append({"call_va":call,"reason":str(exc)})
        from . import native_scanout as S,native_backend_policy as P
        if res is not None:
            try:
                av=B.av_sites(original,res)
                group=presentation_group(original,res,multiple=True)
                if av and group:
                    av_calls=[v[0] for v in av];present_calls=[v[0] for v in group]
                    trial,code,hooks=S.session(parent,cave,state,av_calls,present_calls)
                    export(trial,code,"native-selftest-scanout.xbe",present_calls[0],"scanout_observation",av_calls=av_calls,present_calls=present_calls)
                else:report["scanout_blocker"]="No verified AV and presentation pairing"
            except PatchError as exc:report["scanout_blocker"]=str(exc)
        clear_recognized=False
        if res is not None:
            try:
                from .compact_overlay import identity
                identity(original,res,multiple=True);clear_recognized=True
            except (PatchError,ValueError):pass
            try:
                group=presentation_group(original,res,multiple=True)
                calls=[v[0] for v in group]
                trial,code,hooks=L.session(parent,cave,state,calls)
                export(trial,code,"native-selftest-live.xbe",calls[0],"private_live_panel",present_calls=calls,
                       live_state_bytes=L.STATE_BYTES,clock_import_present=L.slots(parent)[0] is not None,
                       memory_imports_present=all(v is not None for v in L.slots(parent)[1:]))
            except (PatchError,ValueError) as exc:report["native_panel_blocker"]=str(exc)
        if res is not None:
            try:
                calls=[v[0] for v in presentation_group(original,res,multiple=True)]
                extended=False;runtime_resolve=False
                try:
                    effective,_=L.telemetry_imports(parent,r)
                    extended=effective.kernel_imports!=parent.kernel_imports
                except PatchError as exc:
                    effective=parent;report["telemetry_import_blocker"]=str(exc)
                    runtime_resolve=L.slots(parent)[1] is not None
                trial,code,hooks=L.session(parent,cave,state,calls,metrics_only=True,analysis=r,add_imports=extended,runtime_resolve=runtime_resolve)
                slots=L.slots(effective)
                report["telemetry_imports"]={"original_ordinals":[o for o in L.TELEMETRY_ORDINALS if o in parent.kernel_imports.values()],"effective_ordinals":[o for o in L.TELEMETRY_ORDINALS if o in effective.kernel_imports.values()],"extension_experimental":extended,"hardware_verified":False}
                export(trial,code,"native-selftest-metrics.xbe",calls[0],"memory_timing_observation",present_calls=calls,
                       metrics_state_bytes=L.METRICS_BYTES,added_imports=extended,runtime_resolve=runtime_resolve,clock_import_present=slots[0] is not None,
                       memory_imports_present=all(v is not None for v in slots[1:]))
            except (PatchError,ValueError) as exc:report["headless_metrics_blocker"]=str(exc)
        if res is not None:
            from . import native_allocations as A
            try:
                calls=A.candidates(parent,r)
                if calls:
                    try:
                        # Alternate metrics path: no presentation hook dependency.
                        extended=False;runtime_resolve=False
                        try:
                            effective,_=L.telemetry_imports(parent,r)
                            extended=effective.kernel_imports!=parent.kernel_imports
                        except PatchError:
                            effective=parent;runtime_resolve=L.slots(parent)[1] is not None
                        if runtime_resolve or all(v is not None for v in L.slots(effective)[1:]):
                            trial,code,_=L.allocator_metrics_session(parent,r,cave,state,calls[0],add_imports=extended,runtime_resolve=runtime_resolve)
                            export(trial,code,"native-selftest-allocator-metrics.xbe",calls[0],"allocation_metrics_observation",metrics_state_bytes=L.METRICS_BYTES,added_imports=extended,runtime_resolve=runtime_resolve)
                    except (PatchError,ValueError) as exc:report["allocator_metrics_blocker"]=str(exc)
                    try:av_calls=[v[0] for v in B.av_sites(parent,r)][:A.MAX_AV]
                    except PatchError:av_calls=[]
                    try:trial,code,hooks=A.session(parent,r,cave,state,calls,av_calls=av_calls)
                    except PatchError:
                        av_calls=[];trial,code,hooks=A.session(parent,r,cave,state,calls)
                    export(trial,code,"native-selftest-allocations.xbe",calls[0],"allocation_observation",allocation_calls=calls,combined_av_calls=av_calls)
                else:report["allocation_observation_blocker"]="No exact supported allocation call identified"
            except (PatchError,ValueError) as exc:report["allocation_observation_blocker"]=str(exc)
        if res is not None:
            from . import native_runtime_probe as RP,native_input_probe as I
            input_sites=I.sites(parent,r)
            report["input_observation_sites"]=len(input_sites)
            try:
                for i,spec in enumerate(RP.arena_specs(parent,r)[:3],1):
                    try:
                        attached=input_sites
                        try:trial,code,hooks=RP.arena_session(parent,r,cave,state,spec,input_sites=attached)
                        except PatchError:
                            if not attached:raise
                            attached=[];trial,code,hooks=RP.arena_session(parent,r,cave,state,spec)
                        export(trial,code,f"native-selftest-arena-{i:02d}.xbe",spec["stores"][0][0],"arena_highwater_observation",arena_spec=spec,input_sites=attached)
                    except (PatchError,ValueError) as exc:report["arena_runtime_blocker"]=str(exc)
            except (PatchError,ValueError) as exc:report["arena_runtime_blocker"]=str(exc)
            try:
                sites=RP.surface_sites(parent,r)
                if sites:
                    attached=input_sites
                    try:trial,code,hooks=RP.surface_session(parent,r,cave,state,sites,input_sites=attached)
                    except PatchError:
                        if not attached:raise
                        attached=[];trial,code,hooks=RP.surface_session(parent,r,cave,state,sites)
                    export(trial,code,"native-selftest-surfaces.xbe",sites[0][0],"surface_graph_observation",surface_sites=sites,input_sites=attached)
                else:report["surface_runtime_blocker"]="No independently verified conventional D3D call sites"
            except (PatchError,ValueError) as exc:report["surface_runtime_blocker"]=str(exc)
        if res is not None:
            from . import native_memory_ledger as ML
            try:
                pairs=ML.specs(parent,r)
                if pairs:
                    trial,code,hooks=ML.session(parent,r,cave,state,pairs)
                    export(trial,code,"native-selftest-memory-ledger.xbe",pairs[0]["allocation_call_va"],"allocation_lifetime_observation",ledger_pairs=pairs)
                else:report["memory_ledger_blocker"]="No checked allocator/release pair or bounded discovered family recognized"
            except (PatchError,ValueError) as exc:report["memory_ledger_blocker"]=str(exc)
        if unified and res is not None:
            from . import unified_diagnostics as U
            try:
                exact=rebase_analysis(Analyzer(original,learn=False,cancel=stopped).run(),original,parent)
                trial,code,hooks,parts,blocked=U.build(parent,exact)
                export(trial,code,"native-selftest-unified.xbe",hooks[0][0],U.KIND,components=parts)
                report["unified_components"]=parts;report["unified_blockers"]=blocked
            except (PatchError,ValueError,TypeError,KeyError) as exc:report["unified_blocker"]=str(exc)
        report["backend_selection"]=P.select(clear_recognized=clear_recognized)
        report["controls"]=controls
        report["status"]="native_selftest_prepared" if len(controls)>1 else "storage_only_prepared"
        if stopped() or D.read_xbe(path).sha256()!=selected.sha256():raise PatchError("Cancelled or source changed")
        (folder/"native-overlay-report.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
        return {**report,"folder":str(folder)}
    except Exception:
        shutil.rmtree(folder,ignore_errors=True);raise


def decode(raw):
    if len(raw)!=16:raise PatchError("Incomplete native self-test counters")
    entries,status,success,pixels=struct.unpack("<4I",raw)
    return {"hook_entries":entries,"selftest_status":{0:"not_started",1:"running",2:"completed"}.get(status,"invalid"),
            "selftest_passed":status==2 and success==1 and pixels==144,"changed_pixels":pixels,
            "visible_pixels_verified":False}


def prepare_capture(descriptor,*,stopped=lambda:False,memory_stream=False):
    """Reconstruct and verify the diagnostic locally once, before starting the guest."""
    from .xbe import Xbe
    from .xbdm_reader import DebugError
    from datetime import datetime,timezone
    dp=Path(descriptor)
    if dp.is_symlink() or not dp.is_file() or dp.stat().st_size>16384:raise DebugError("Invalid native self-test descriptor")
    m=json.loads(dp.read_text(encoding="utf-8"))
    name=m.get("file")
    if (m.get("schema")!=SCHEMA or not isinstance(name,str) or not name.startswith("native-selftest-") or Path(name).name!=name or not name.endswith(".xbe")
        or any(type(m.get(k))!=int or not 0x10000<=m[k]<0x7fff0000 for k in ("call_va","code_va","state_va"))
        or m.get("state_bytes")!=STATE_BYTES):raise DebugError("Invalid native self-test identity")
    local=dp.parent/name;storage=dp.parent/"storage-only.xbe"
    if any(v.is_symlink() or not v.is_file() or v.stat().st_size>256*1024*1024 for v in (local,storage)):raise DebugError("Missing local native self-test or storage control")
    parent=D.read_xbe(storage);candidate=D.read_xbe(local)
    if parent.sha256()!=m.get("source_sha256") or candidate.sha256()!=m.get("patched_sha256"):raise DebugError("Native self-test files changed")
    pair=reservation(parent)
    call,cave,state=(m[k] for k in ("call_va","code_va","state_va"))
    if not pair or (cave,state)!=(pair[0].vaddr,pair[1].vaddr) or STATE_BYTES>pair[1].raw_size:raise DebugError("Invalid native workspace placement")
    def original_analysis():
        # Reconstruct the exact original via its allocator rollback journal.
        # Scanning appended zero-filled RX pages invents workspace functions.
        original,_=verified_parent(storage,parent)
        if original is None:raise DebugError("Diagnostic original identity unavailable")
        return rebase_analysis(Analyzer(original,learn=False,cancel=stopped).run(),original,parent)
    from . import native_bootstrap as B
    kind=m.get("kind")
    pool_specs=[]
    if kind=="unified_observation":
        from . import unified_diagnostics as U,tagged_pool as TP
        analysis=original_analysis()
        session,code,hooks,parts,_=U.build(parent,analysis)
        pool_specs=TP.discover(parent,analysis)
        if m.get("components")!=parts or call!=hooks[0][0]:raise DebugError("Unified component identity differs")
        hook=None
    elif kind=="loader_entry":
        if call!=parent.base+B.ENTRY_OFF:raise DebugError("Loader entry descriptor differs")
        session,code=B.entry_session(parent,cave,state);hook=None
    elif kind=="display_mode_observation":
        session,code,hook=B.av_session(parent,call,cave,state)
    elif kind=="display_mode_entry_observation":
        session,code,hook=B.av_entry_session(parent,call,cave,state)
    elif kind=="allocation_metrics_observation":
        from . import native_live as L
        if m.get("metrics_state_bytes")!=L.METRICS_BYTES or type(m.get("added_imports"))!=bool:raise DebugError("Invalid allocator metrics descriptor")
        analysis=original_analysis()
        session,code,hook=L.allocator_metrics_session(parent,analysis,cave,state,call,add_imports=m["added_imports"],runtime_resolve=m.get("runtime_resolve") is True)
    elif kind=="scanout_observation":
        from . import native_scanout as S
        if not isinstance(m.get("present_calls"),list) or not m["present_calls"] or call!=m["present_calls"][0]:raise DebugError("Invalid scanout descriptor")
        session,code,hooks=S.session(parent,cave,state,m.get("av_calls"),m["present_calls"]);hook=None
    elif kind=="allocation_observation":
        from . import native_allocations as A
        calls=m.get("allocation_calls")
        if not isinstance(calls,list) or not calls or call!=calls[0]:raise DebugError("Invalid allocation observation descriptor")
        analysis=original_analysis()
        av_calls=m.get("combined_av_calls",[])
        session,code,hooks=A.session(parent,analysis,cave,state,calls,av_calls=av_calls);hook=None
    elif kind=="memory_timing_observation":
        from . import native_live as L
        if m.get("metrics_state_bytes")!=L.METRICS_BYTES or type(m.get("added_imports"))!=bool or not isinstance(m.get("present_calls"),list) or not m["present_calls"] or call!=m["present_calls"][0]:raise DebugError("Invalid headless telemetry descriptor")
        analysis=original_analysis() if m["added_imports"] else None
        session,code,hooks=L.session(parent,cave,state,m["present_calls"],metrics_only=True,analysis=analysis,add_imports=m["added_imports"],runtime_resolve=m.get("runtime_resolve") is True);hook=None
    elif kind=="private_live_panel":
        from . import native_live as L
        if m.get("live_state_bytes")!=L.STATE_BYTES or not isinstance(m.get("present_calls"),list) or not m["present_calls"] or call!=m["present_calls"][0]:raise DebugError("Invalid native panel descriptor")
        session,code,hooks=L.session(parent,cave,state,m["present_calls"]);hook=None
    elif kind in ("arena_highwater_observation","surface_graph_observation"):
        from . import native_runtime_probe as RP,native_input_probe as I
        input_sites=m.get("input_sites",[])
        if not isinstance(input_sites,list):raise DebugError("Invalid input probe sites")
        analysis=original_analysis()
        if kind=="arena_highwater_observation":
            spec=m.get("arena_spec")
            if not isinstance(spec,dict) or not spec.get("stores") or call!=spec["stores"][0][0]:raise DebugError("Invalid arena descriptor")
            session,code,hooks=RP.arena_session(parent,analysis,cave,state,spec,input_sites=input_sites)
            runtime_size=RP.arena_size(spec)
        else:
            sites=m.get("surface_sites")
            if not isinstance(sites,list) or not sites or call!=sites[0][0]:raise DebugError("Invalid surface descriptor")
            session,code,hooks=RP.surface_session(parent,analysis,cave,state,sites,input_sites=input_sites)
            runtime_size=RP.surface_size(sites)
        hook=None
    elif kind=="allocation_lifetime_observation":
        from . import native_memory_ledger as ML
        pairs=m.get("ledger_pairs")
        if not isinstance(pairs,list) or not pairs or call!=pairs[0].get("allocation_call_va"):raise DebugError("Invalid allocation ledger descriptor")
        analysis=original_analysis()
        session,code,hooks=ML.session(parent,analysis,cave,state,pairs);hook=None
    elif kind=="private_scratch_selftest":
        old=parent.read_va(call,5)
        if old is None or len(old)!=5 or old[0]!=0xe8:raise DebugError("Original presentation call differs")
        target=call+5+struct.unpack_from("<i",old,1)[0]
        code=payload(cave,state,target)
        hook=b"\xe8"+_rel32(call,cave)
        recs=[Recipe("native-selftest-code","Native raster self-test",cave,bytes(len(code)),code,category="diagnostics"),
              Recipe("native-selftest-hook","Redirect one reviewed presentation call",call,old,hook,category="diagnostics")]
        session=checked_session(parent,recs)
    else:raise DebugError("Unknown native qualification kind")
    variant_signatures=[]
    expected=session.xbe
    if "fmv_pair_variant" in m or "fmv_pair_plan_sha256" in m:
        if kind!="memory_timing_observation" or not memory_stream:raise DebugError("Matched FMV variant requires native memory recording")
        from .fmv_native_pair import apply_variant
        original,_=verified_parent(storage,parent)
        original_res=Analyzer(original,learn=False,cancel=stopped).run()
        expected,variant_signatures=apply_variant(original,original_res,session.xbe,m.get("fmv_pair_plan_sha256"),m.get("fmv_pair_variant"),code,hooks,cave,state)
    if len(code)!=m.get("code_bytes") or len(code)>pair[0].raw_size or expected.sha256()!=candidate.sha256():raise DebugError("Native candidate reconstruction differs")
    if memory_stream:
        from .native_memory_capture import Stream
        from . import native_live as Live
        if kind=="unified_observation":
            metrics=[v for v in parts if v["kind"]=="memory_timing_observation"]
            if len(metrics)!=1:raise DebugError("Requires one reconstructed memory component")
            metric=metrics[0]
            address=metric["state_va"]
            if metric["state_bytes"]!=Live.METRICS_BYTES:raise DebugError("Memory component size differs")
            # Include the presentation chain in fast per-poll verification.
            relevant=[v for v in parts if v["kind"] in ("memory_timing_observation","scanout_observation")]
            quick=[(v["code_va"],candidate.read_va(v["code_va"],v["code_bytes"])) for v in relevant]
            present=set(metric["present_calls"])
            quick.extend((va,b) for va,b in hooks if va in present)
            if not present or not present.issubset({va for va,_ in hooks}):raise DebugError("Memory presentation hooks unavailable")
            full=[(cave,code),*hooks]
        elif kind=="memory_timing_observation":
            address=state
            full=quick=[(cave,code),*hooks]
        else:raise DebugError("Select a unified or headless memory diagnostic descriptor")
        restored=verified_parent(storage,parent)
        if not restored:raise DebugError("Original identity unavailable")
        original,_=restored
        return Stream(original.sha256(),candidate.sha256(),kind,local.stat().st_size,address,[*full,*variant_signatures],[*quick,*variant_signatures])
    from .tagged_pool import Tracker
    pool_tracker=Tracker();pool_last=0.0
    def sample(monitor,*,stopped=lambda:False):
        nonlocal pool_last
        running=monitor.running_image()
        # Deployment can rename the candidate to default.xbe. Compare bytes
        # rather than requiring the local descriptive filename.
        if monitor.hash_running_xbe(running,local.stat().st_size,stopped=stopped)!=candidate.sha256():raise DebugError("Running executable disk identity differs")
        regions=monitor.readable_regions()
        def read(va,n):
            chunk=min(1024,max(64,getattr(monitor,"probe_read_chunk",64)))
            return b"".join(monitor.read_probe_bytes(va+i,min(chunk,n-i),regions) for i in range(0,n,chunk))
        def verify():
            if stopped():raise DebugError("Cancelled")
            if (hook is not None and read(call,len(hook))!=hook) or read(cave,len(code))!=code or monitor.running_image()!=running:raise DebugError("Live native trampoline differs")
            if kind in ("scanout_observation","private_live_panel","memory_timing_observation","allocation_observation","arena_highwater_observation","surface_graph_observation","allocation_lifetime_observation","unified_observation") and any(read(va,len(raw))!=raw for va,raw in hooks):raise DebugError("Live scanout hook differs")
        verify()
        if kind=="unified_observation":
            result=U.decode(parent,parts,read,coherent=getattr(monitor,"coherent_read",None))
            if pool_specs:
                import time
                now=time.monotonic()
                if now-pool_last>=5 and not stopped():
                    pool_last=now
                    from . import tagged_pool as TP
                    observed=TP.capture(read,pool_specs,private=True)
                    pool_tracker.observe(now,observed)
                result["tagged_pool_observations"]=pool_tracker.results(now)
            verify()
            return {"schema":"xbetune-native-overlay-observation-v1","utc":datetime.now(timezone.utc).isoformat(),"kind":kind,"source_sha256":m["source_sha256"],"patched_sha256":candidate.sha256(),"running_disk_identity_verified":True,"live_hook_and_payload_verified":True,**result}
        if kind=="allocation_lifetime_observation":
            result=ML.sample(read,state,pairs)
            result["kind"]=kind;verify()
            return {"schema":"xbetune-native-overlay-observation-v1","utc":datetime.now(timezone.utc).isoformat(),
                    "source_sha256":m["source_sha256"],"patched_sha256":candidate.sha256(),
                    "running_disk_identity_verified":True,"live_hook_and_payload_verified":True,**result}
        n=runtime_size if kind in ("arena_highwater_observation","surface_graph_observation") else A.record_size(calls,av_calls,extended=True) if kind=="allocation_observation" else L.METRICS_BYTES if kind in ("memory_timing_observation","allocation_metrics_observation") else L.STATE_HEADER if kind=="private_live_panel" else S.STATE_BYTES if kind=="scanout_observation" else B.AV_STATE_BYTES if kind in ("display_mode_observation","display_mode_entry_observation") else 16
        raw=read(state,n);again=read(state,n)
        if kind=="scanout_observation":
            # Recurring counts can legitimately change. Require AV mode words
            # and the scanout sample's address/flags to remain stable.
            if raw[4:40]!=again[4:40] or raw[60:76]!=again[60:76] or struct.unpack_from("<I",again,4)[0]:raise DebugError("Scanout observation changing; read again")
        elif kind in ("memory_timing_observation","allocation_metrics_observation"):
            # Frame-history words can change on each presentation. Compare only the
            # published update generation, rate/memory sample and both lock words.
            for attempt in range(4):
                if raw[24:28]==again[24:28] and raw[36:52]==again[36:52] and raw[156:]==again[156:] and not struct.unpack_from("<I",raw,4)[0] and not struct.unpack_from("<I",again,4)[0]:break
                if stopped():raise DebugError("Cancelled")
                raw=read(state,n);again=read(state,n)
            else:raise DebugError("Headless telemetry changing; read again")
        elif kind=="private_live_panel":
            # Published metrics may change between refreshes; accept only a
            # coherent unlocked pair with identical update and memory values.
            if raw[24:28]!=again[24:28] or raw[68:84]!=again[68:84] or struct.unpack_from("<I",again,4)[0]:raise DebugError("Native panel updating; read again")
        elif kind in ("arena_highwater_observation","surface_graph_observation") and raw!=again:
            coherent=getattr(monitor,"coherent_read",None)
            if coherent is None:raise DebugError("Runtime observation changing; read again")
            with coherent():
                raw=read(state,n);again=read(state,n)
            if raw!=again:raise DebugError("Runtime observation changing; read again")
        elif kind!="allocation_observation" and raw[4:]!=again[4:]:raise DebugError("Native observation still changing; read again")
        if kind=="loader_entry":
            count=struct.unpack_from("<I",again)[0]
            result={"bootstrap_entries":count,"bootstrap_execution_observed":True if count else None,"visible_pixels_verified":False}
        elif kind=="display_mode_observation":result=B.decode_av(again)
        elif kind=="display_mode_entry_observation":result=B.decode_av_entry(again)
        elif kind=="allocation_metrics_observation":result=L.decode_allocator_metrics(again)
        elif kind=="scanout_observation":
            from . import native_backend_policy as P
            result=S.decode(again);result["backend_selection"]=P.select(native_observation=result)
        elif kind=="allocation_observation":result=A.decode(parent,calls,raw,again,av_calls=av_calls)
        elif kind=="memory_timing_observation":result=L.decode_metrics(again)
        elif kind=="private_live_panel":result=L.decode(again)
        elif kind=="arena_highwater_observation":result=RP.arena_decode(again,spec)
        elif kind=="surface_graph_observation":result=RP.surface_decode(again,sites)
        else:result=decode(again)
        if kind in ("arena_highwater_observation","surface_graph_observation") and input_sites:
            # Separate activity counters from the primary diagnostic sample.
            try:
                a=read(state+runtime_size,I.SIZE);b=read(state+runtime_size,I.SIZE)
                if a!=b and hasattr(monitor,"coherent_read"):
                    with monitor.coherent_read():a=read(state+runtime_size,I.SIZE);b=read(state+runtime_size,I.SIZE)
                if a==b:result["input_observation"]=I.decode(b)
            except (ValueError,OSError):pass
        result["kind"]=kind;verify()
        return {"schema":"xbetune-native-overlay-observation-v1","utc":datetime.now(timezone.utc).isoformat(),
                "source_sha256":m["source_sha256"],"patched_sha256":candidate.sha256(),
                "running_disk_identity_verified":True,"live_hook_and_payload_verified":True,**result}

    return sample


def capture(descriptor,monitor,*,stopped=lambda:False):
    """Read only the known self-test words after exact local/live replay."""
    return prepare_capture(descriptor,stopped=stopped)(monitor,stopped=stopped)
