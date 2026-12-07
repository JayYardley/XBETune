"""Local stage-probe descriptors and bounded read-only capture."""
from pathlib import Path
import json,struct
from hashlib import sha256
from datetime import datetime,timezone
from .xbe import Xbe
from .patch import PatchError
from .xbdm_reader import DebugError

def return_blob(cave,target,storage):
    """Explicitly confirmed stdcall HRESULT fn(one DWORD), preserve returned EAX/flags."""
    from .adaptive_graphics import _rel32
    from .runtime_graphics import u32
    b=b"\x9c\xf0\xff\x05"+u32(storage)+b"\x9d" # count entry, preserve flags
    b+=b"\xff\x74\x24\x04" # copy original argument for nested stdcall
    b+=b"\xe8"+_rel32(cave+len(b),target)
    b+=b"\x9c\xf0\xff\x05"+u32(storage+4)+b"\xa3"+u32(storage+8)+b"\x9d\xc2\x04\x00"
    return b

def return_recipes(xbe,analysis,call,cave,storage):
    from .engine_experiments import direct_target,stack_abi,hook_recipes
    if storage%4:raise PatchError("Probe storage must be aligned")
    _,target=direct_target(xbe,analysis,call);stack_abi(analysis,target,4)
    name=(analysis.funcs[target].name or "").lower().replace("_","")
    if not any(n in name for n in ("createdevice","resetdevice","d3ddevicereset","createrendertarget","createdepthstencilsurface")):
        raise PatchError("Return probe requires a named graphics initialization/allocation function")
    return hook_recipes(xbe,analysis,call,cave,return_blob(cave,target,storage),"graphics stage probe",(storage,bytes(12)))

def descriptor(source,patched,filename,call,cave,storage,mode,*,pair_info=None):
    d={"schema":"xbetune-stage-probe-v1","source_sha256":source.sha256(),"patched_sha256":patched.sha256(),
            "output_filename":Path(filename).name,"call":call,"cave":cave,"storage":storage,"mode":mode}
    if mode in ("persistent_scene_reuse","persistent_scene_draw","persistent_game_draw","persistent_frame_copy","hd_region_composite"):
        from .persistent_scene_probe import validate
        if not isinstance(pair_info,dict):raise PatchError("Missing reuse identities")
        d.update({k:pair_info[k] for k in ("scene_configuration","scene_target","scene_apis","scene_presentation_argc","reuse_boundaries")})
        validate(patched,d)
    if mode=="runtime_scale_trial":
        from .runtime_scale_trial import validate,KEYS
        if not isinstance(pair_info,dict):raise PatchError("Missing runtime trial identities")
        d.update({k:pair_info[k] for k in KEYS})
        if "trial_response" in pair_info:d["trial_response"]=pair_info["trial_response"]
        if "trial_repeat" in pair_info:d["trial_repeat"]=pair_info["trial_repeat"]
        validate(patched,d)
    if mode=="frame_timing":
        from .frame_timing_probe import validate
        if not isinstance(pair_info,dict):raise PatchError("Missing timing identities")
        d.update({k:pair_info[k] for k in ("timing_present","timing_wait","timing_boundaries")})
        validate(patched,d)
    if mode=="visibility_query":
        from .visibility_query_probe import validate
        if not isinstance(pair_info,dict):raise PatchError("Missing visibility identities")
        d.update({k:pair_info[k] for k in ("visibility_site","visibility_boundaries")})
        validate(patched,d)
    if mode=="frame_lifecycle":
        from .frame_lifecycle_probe import validate
        if not isinstance(pair_info,dict):raise PatchError("Missing lifecycle identities")
        d["lifecycle_sites"]=pair_info["lifecycle_sites"]
        validate(patched,d)
    if mode in ("surface_lifetime","surface_ledger"):
        from .surface_lifetime import validate
        if not isinstance(pair_info,dict):raise PatchError("Missing paired surface identity")
        d.update({k:pair_info[k] for k in ("release","surface_target","release_target","output_slot")})
        if mode=="surface_ledger" and "ledger_boundaries" in pair_info:
            from .guarded_surface_ledger import validate
            d["ledger_boundaries"]=pair_info["ledger_boundaries"]
        validate(patched,d)
    if mode in ("direct_scene_allocation","direct_scene_binding","direct_scene_state","direct_scene_draw","direct_scene_pixels","direct_scene_render","direct_scene_sampler","direct_scene_normalized","direct_scene_normalized_pixels"):
        from .direct_scene_probe import validate
        if not isinstance(pair_info,dict):raise PatchError("Missing direct scene allocation identity")
        d.update({k:pair_info[k] for k in ("scene_configuration","scene_apis","scene_target","scene_presentation_argc")})
        validate(patched,d)
    if mode=="fmv_resource_trace":
        from .fmv_resource_trace import validate,KEYS
        if not isinstance(pair_info,dict):raise PatchError("Missing FMV trace identity")
        d.update({k:pair_info[k] for k in KEYS})
        validate(patched,d)
    if mode=="fmv_combined_observation":
        from .fmv_combined_observation import validate,KEYS
        if not isinstance(pair_info,dict):raise PatchError("Missing paired FMV identity")
        d.update({k:pair_info[k] for k in KEYS})
        validate(patched,d)
    if mode=="surface_observation":
        from .surface_runtime_probe import validate
        if not isinstance(pair_info,dict):raise PatchError("Missing surface observation identity")
        d.update({k:pair_info[k] for k in ("surface_kind","surface_target")})
        validate(patched,d)
    if mode in ("allocation","allocation_pressure"):
        old=source.read_va(call,6)
        if not old or old[:2]!=b"\xff\x15":raise PatchError("Invalid original allocator hook")
        d["slot"]=struct.unpack_from("<I",old,2)[0];d["ordinal"]=source.kernel_imports.get(d["slot"])
    if mode=="reservation_outcome":
        from .reservation_probe import validate
        if not isinstance(pair_info,dict):raise PatchError("Missing reservation identity")
        d.update({k:pair_info[k] for k in ("ordinal","first_block","later_block","gap")})
        if "release_slot" in pair_info:d["release_slot"]=pair_info["release_slot"]
        validate(patched,d)
    if mode=="allocation_order_trace":
        from .allocation_order_probe import validate
        if not isinstance(pair_info,dict):raise PatchError("Missing paired allocator identity")
        d.update({k:pair_info[k] for k in ("later","slot","ordinal","later_slot","later_ordinal")})
        if "release" in pair_info:d.update({k:pair_info[k] for k in ("release","release_slot")})
        if "stats_slot" in pair_info:d["stats_slot"]=pair_info["stats_slot"]
        validate(patched,d)
    if mode=="allocation_pressure":
        from .allocation_pressure import stats_slot,validate
        d["stats_slot"]=stats_slot(source)
        validate(patched,d)
    if mode in ("memory_pair","memory_trace","memory_ledger"):
        if not isinstance(pair_info,dict):raise PatchError("Missing paired release identity")
        d.update({k:pair_info[k] for k in ("release","slot","release_slot","ordinal")})
        from .paired_memory_probe import validate
        validate(patched,d)
    if mode=="physical_pages":
        if not isinstance(pair_info,dict):raise PatchError("Missing physical statistics identity")
        d.update({k:pair_info[k] for k in ("slot","buffer","padding")})
        from .physical_pages_probe import validate
        validate(patched,d)
    if mode=="arena_multi":
        if not isinstance(pair_info,dict):raise PatchError("Missing multi-writer arena identity")
        d.update({k:pair_info[k] for k in ("base","cursor","end","capacity","writers","padding")})
        from .arena_multi import validate
        validate(patched,d)
    if mode=="arena_highwater":
        if not isinstance(pair_info,dict):raise PatchError("Missing arena identity")
        d.update({k:pair_info[k] for k in ("base","cursor","end","capacity","bump")})
        from .arena_highwater import validate
        validate(patched,d)
    return d

def validate_descriptor(path):
    p=Path(path);d=json.loads(p.read_text(encoding="utf-8"))
    name=d.get("output_filename","")
    if d.get("schema")!="xbetune-stage-probe-v1" or not name or Path(name).name!=name:raise DebugError("Invalid probe descriptor")
    x=Xbe.load(str(p.with_name(name)))
    if x.sha256()!=d.get("patched_sha256"):raise DebugError("Instrumented XBE does not match descriptor")
    call,cave,storage=(d.get(k) for k in ("call","cave","storage"))
    if any(type(v)!=int or not 0x10000<=v<0x80000000 for v in (call,cave,storage)) or storage%4:raise DebugError("Invalid probe addresses")
    mode=d.get("mode")
    if mode in ("persistent_scene_reuse","persistent_scene_draw","persistent_game_draw","persistent_frame_copy","hd_region_composite"):
        from .persistent_scene_probe import validate
        hook,stub,_=validate(x,d)
        return d,hook,stub
    if mode=="runtime_scale_trial":
        from .runtime_scale_trial import validate
        hook,stub,_=validate(x,d)
        return d,hook,stub
    if mode=="frame_timing":
        from .frame_timing_probe import validate
        hook,stub,_=validate(x,d)
        return d,hook,stub
    if mode=="visibility_query":
        from .visibility_query_probe import validate
        hook,stub,_=validate(x,d)
        return d,hook,stub
    if mode=="frame_lifecycle":
        from .frame_lifecycle_probe import validate
        hook,stub,_=validate(x,d)
        return d,hook,stub
    if mode in ("surface_lifetime","surface_ledger"):
        from .surface_lifetime import validate
        if mode=="surface_ledger" and "ledger_boundaries" in d:
            from .guarded_surface_ledger import validate
        hook,stub,_=validate(x,d)
        return d,hook,stub
    if mode in ("direct_scene_allocation","direct_scene_binding","direct_scene_state","direct_scene_draw","direct_scene_pixels","direct_scene_render","direct_scene_sampler","direct_scene_normalized","direct_scene_normalized_pixels"):
        from .direct_scene_probe import validate
        return d,*validate(x,d)
    if mode=="fmv_resource_trace":
        from .fmv_resource_trace import validate
        hook,stub,_=validate(x,d)
        return d,hook,stub
    if mode=="fmv_combined_observation":
        from .fmv_combined_observation import validate
        hook,stub,_=validate(x,d)
        return d,hook,stub
    if mode=="surface_observation":
        from .surface_runtime_probe import validate
        return d,*validate(x,d)
    if mode in ("memory_pair","memory_trace","memory_ledger"):
        from .paired_memory_probe import validate
        hook,stub,_=validate(x,d);return d,hook,stub
    if mode=="physical_pages":
        from .physical_pages_probe import validate
        hook,stub=validate(x,d);return d,hook,stub
    if mode=="arena_multi":
        from .arena_multi import validate
        hook,stub,_=validate(x,d);return d,hook,stub
    if mode=="arena_highwater":
        from .arena_highwater import validate
        hook,stub,_=validate(x,d);return d,hook,stub
    if mode=="reservation_outcome":
        from .reservation_probe import validate
        hook,stub=validate(x,d);return d,hook,stub
    if mode=="allocation_order_trace":
        from .allocation_order_probe import validate
        hook,stub,_=validate(x,d);return d,hook,stub
    if mode=="allocation_pressure":
        from .allocation_pressure import validate
        hook,stub=validate(x,d);return d,hook,stub
    if mode=="allocation":
        from .allocation_probe import validate
        hook,stub=validate(x,d);return d,hook,stub
    if mode not in ("counter","return"):raise DebugError("Unsupported probe type")
    hook=x.read_va(call,5)
    if not hook or hook[:1]!=b"\xe8" or call+5+struct.unpack_from("<i",hook,1)[0]!=cave:raise DebugError("Hook bytes do not identify the probe")
    n=14 if mode=="counter" else len(return_blob(cave,cave,storage))
    stub=x.read_va(cave,n);data=x.read_va(storage,4 if mode=="counter" else 12)
    for va,size,executable in ((call,5,True),(cave,n,True),(storage,len(data or b""),False)):
        sec=x.section_of_va(va)
        if not sec or not size or va+size>sec.vaddr+min(sec.vsize,sec.raw_size) or (not sec.executable if executable else not sec.writable):raise DebugError("Invalid probe section")
    prefix=b"\x9c\xf0\xff\x05"+struct.pack("<I",storage)+b"\x9d"
    if not stub or not stub.startswith(prefix) or data!=bytes(len(data or b"")):raise DebugError("Probe code/storage does not match descriptor")
    if mode=="counter":
        if stub[9:10]!=b"\xe9":raise DebugError("Invalid counter trampoline")
    else:
        target=cave+18+struct.unpack_from("<i",stub,14)[0]
        if stub!=return_blob(cave,target,storage):raise DebugError("Invalid return probe wrapper")
    return d,hook,stub

def capture(path,monitor):
    d,hook,stub=validate_descriptor(path)
    regions=monitor.readable_regions()
    def read(va,n):return b"".join(monitor.read_probe_bytes(va+i,min(64,n-i),regions) for i in range(0,n,64))
    if read(d["call"],len(hook))!=hook or read(d["cave"],len(stub))!=stub:
        raise DebugError("Running title does not contain the exact probe hook")
    if d["mode"] in ("persistent_scene_reuse","persistent_scene_draw","persistent_game_draw","persistent_frame_copy","hd_region_composite"):
        from .persistent_scene_probe import validate,capture as capture_reuse
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"]:raise DebugError("Instrumented XBE changed")
        _,_,hooks=validate(x,d)
        signatures=[(va,x.read_va(va,16)) for va in sorted({d["scene_target"],*d["scene_apis"].values(),*[r[1] for r in d["reuse_boundaries"]]})]
        def verify():
            if any(read(va,len(h))!=h for va,h in hooks) or read(d["cave"],len(stub))!=stub:
                raise DebugError("Reuse hook differs")
            if any(raw is None or len(raw)!=16 or read(va,16)!=raw for va,raw in signatures):
                raise DebugError("Reuse target identity differs")
            for row in d["scene_configuration"].get("hd_mode_sites",[]):
                va,n=row["insn_va"],row["insn_len"]
                if read(va,n)!=x.read_va(va,n):raise DebugError("Live HD mode/viewport instruction differs")
        verify()
        result=capture_reuse(read,d["storage"],d["scene_configuration"])
        verify()
        return {"schema":"xbetune-stage-sample-v1","source_sha256":d["source_sha256"],
                "patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),**result}
    if d["mode"] in ("frame_timing","runtime_scale_trial"):
        trial=d["mode"]=="runtime_scale_trial"
        if trial:
            from .runtime_scale_trial import validate,capture as capture_timing
        else:
            from .frame_timing_probe import validate,capture as capture_timing
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"]:raise DebugError("Instrumented XBE changed")
        _,_,hooks=validate(x,d)
        targets={r[1] for r in (d["timing_present"],d["timing_wait"],*d["timing_boundaries"])}
        if trial:targets.add(d["trial_scale"][1])
        signatures=[(va,x.read_va(va,16)) for va in sorted(targets)]
        def verify():
            if any(read(va,len(h))!=h for va,h in hooks) or read(d["cave"],len(stub))!=stub:
                raise DebugError("Timing observer hook differs")
            if trial:
                w,p=d["timing_wait"][0],d["timing_present"][0]
                if read(w+5,p-w-5)!=x.read_va(w+5,p-w-5) or read(p+5,10)!=x.read_va(p+5,10):raise DebugError("Runtime trial arguments differ")
            if any(raw is None or len(raw)!=16 or read(va,16)!=raw for va,raw in signatures):raise DebugError("Timing target differs")
        running=monitor.running_image()
        if running.rsplit("\\",1)[-1].casefold()!=d["output_filename"].casefold():raise DebugError("Running executable differs")
        verify()
        if trial:
            from .runtime_scale_trial import descriptor_response,descriptor_repeat,assessment
            result=capture_timing(read,d["storage"],response=descriptor_response(d),repeat=descriptor_repeat(d))
            result["assessment"]=assessment(result)
            result["requested_reduced_factor"]=d["trial_factor"]
        else:result=capture_timing(read,d["storage"])
        verify()
        if monitor.running_image()!=running:raise DebugError("Running executable changed during capture")
        return {"schema":"xbetune-stage-sample-v1","source_sha256":d["source_sha256"],"patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),**result}
    if d["mode"]=="visibility_query":
        from .visibility_query_probe import validate,capture as capture_visibility
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"]:raise DebugError("Instrumented XBE changed")
        _,_,hooks=validate(x,d)
        row=d["visibility_site"]
        targets={row[1],*[r[1] for r in d["visibility_boundaries"]]}
        signatures=[(va,x.read_va(va,16)) for va in sorted(targets)]
        def verify():
            if any(read(va,len(h))!=h for va,h in hooks) or read(d["cave"],len(stub))!=stub or read(row[0]-15,15)!=x.read_va(row[0]-15,15):
                raise DebugError("Visibility observer hook or arguments differ")
            if any(raw is None or len(raw)!=16 or read(va,16)!=raw for va,raw in signatures):raise DebugError("Visibility target differs")
        running=monitor.running_image()
        if running.rsplit("\\",1)[-1].casefold()!=d["output_filename"].casefold():raise DebugError("Running executable differs")
        verify();result=capture_visibility(read,d["storage"]);verify()
        if monitor.running_image()!=running:raise DebugError("Running executable changed during capture")
        return {"schema":"xbetune-stage-sample-v1","source_sha256":d["source_sha256"],"patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),**result}
    if d["mode"]=="frame_lifecycle":
        from .frame_lifecycle_probe import validate,capture as capture_lifecycle
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"]:raise DebugError("Instrumented XBE changed")
        _,_,hooks=validate(x,d)
        signatures=[(va,x.read_va(va,16)) for va in sorted({r[1] for r in d["lifecycle_sites"]})]
        def verify():
            if any(read(va,len(h))!=h for va,h in hooks) or read(d["cave"],len(stub))!=stub:
                raise DebugError("Lifecycle hook differs")
            if any(raw is None or len(raw)!=16 or read(va,16)!=raw for va,raw in signatures):
                raise DebugError("Lifecycle target identity differs")
        verify()
        result=capture_lifecycle(read,d["storage"],d["lifecycle_sites"])
        verify()
        return {"schema":"xbetune-stage-sample-v1","source_sha256":d["source_sha256"],
                "patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),**result}
    if d["mode"]=="surface_ledger" and "ledger_boundaries" in d:
        from .guarded_surface_ledger import validate,capture as capture_guarded
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"]:raise DebugError("Instrumented XBE changed")
        _,_,hooks=validate(x,d)
        targets={d["surface_target"],d["release_target"],*[r[1] for r in d["ledger_boundaries"]]}
        signatures=[(va,x.read_va(va,16)) for va in sorted(targets)]
        def verify():
            if any(read(va,len(h))!=h for va,h in hooks) or read(d["cave"],len(stub))!=stub:
                raise DebugError("Guarded ledger hook differs")
            if any(raw is None or len(raw)!=16 or read(va,16)!=raw for va,raw in signatures):
                raise DebugError("Guarded ledger target differs")
        running=monitor.running_image()
        if running.rsplit("\\",1)[-1].casefold()!=d["output_filename"].casefold():raise DebugError("Running executable differs")
        verify();result=capture_guarded(read,d["storage"]);verify()
        if monitor.running_image()!=running:raise DebugError("Running executable changed during ledger capture")
        return {"schema":"xbetune-stage-sample-v1","source_sha256":d["source_sha256"],
                "patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),**result}
    if d["mode"] in ("surface_lifetime","surface_ledger"):
        from .surface_lifetime import validate,capture as capture_lifetime
        if d["mode"]=="surface_ledger":
            from .surface_ledger import capture as capture_lifetime
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"]:raise DebugError("Instrumented XBE changed")
        _,_,other=validate(x,d)
        if read(d["release"],len(other))!=other:raise DebugError("Running title lacks matching release hook")
        result=capture_lifetime(read,d["storage"])
        if read(d["call"],len(hook))!=hook or read(d["cave"],len(stub))!=stub or read(d["release"],len(other))!=other:
            raise DebugError("Paired surface hook changed during capture")
        return {"schema":"xbetune-stage-sample-v1","source_sha256":d["source_sha256"],
                "patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),**result}
    if d["mode"] in ("direct_scene_allocation","direct_scene_binding","direct_scene_state","direct_scene_draw","direct_scene_pixels","direct_scene_render","direct_scene_sampler","direct_scene_normalized","direct_scene_normalized_pixels"):
        from .direct_scene_probe import capture as capture_scene
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"]:raise DebugError("Instrumented XBE changed")
        signatures=[(v,x.read_va(v,16)) for v in [d["scene_target"],*d["scene_apis"].values()]]
        def verify():
            if d["mode"] in ("direct_scene_sampler","direct_scene_normalized","direct_scene_normalized_pixels"):
                va=d["scene_apis"]["sampler_deferred"];n=len(bytes.fromhex(d["scene_configuration"]["sampler_contract"]["body"]))
                if read(va,n)!=x.read_va(va,n):raise DebugError("Sampler setter body differs")
            if d["mode"] in ("direct_scene_render","direct_scene_normalized","direct_scene_normalized_pixels"):
                va=d["scene_apis"]["render_deferred"]
                if read(va,21)!=x.read_va(va,21):raise DebugError("Deferred setter body differs")
            if any(raw is None or len(raw)!=16 or read(v,16)!=raw for v,raw in signatures):raise DebugError("Borrowed graphics API signatures differ")
            if read(d["call"],len(hook))!=hook or read(d["cave"],len(stub))!=stub:raise DebugError("Scene allocation hook differs")
        pixel_mode=d["mode"] in ("direct_scene_pixels","direct_scene_normalized_pixels")
        if pixel_mode:
            running=monitor.running_image()
            if running.rsplit("\\",1)[-1].casefold()!=d["output_filename"].casefold():
                raise DebugError("Running executable name differs from the private pixel test")
        verify()
        result=capture_scene(read,d["storage"],d["scene_configuration"],
            binding="normalized_pixels" if d["mode"]=="direct_scene_normalized_pixels" else "normalized" if d["mode"]=="direct_scene_normalized" else "sampler" if d["mode"]=="direct_scene_sampler" else "render" if d["mode"]=="direct_scene_render" else "pixels" if pixel_mode else "draw" if d["mode"]=="direct_scene_draw" else "state" if d["mode"]=="direct_scene_state" else d["mode"]=="direct_scene_binding",
            excluded=[(s.vaddr,s.vaddr+s.vsize) for s in x.sections] if pixel_mode else ())
        verify()
        if pixel_mode and monitor.running_image()!=running:raise DebugError("Running executable changed during pixel capture")
        return {"schema":"xbetune-stage-sample-v1","source_sha256":d["source_sha256"],
                "patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),
                "mode":d["mode"],**result}
    if d["mode"]=="fmv_resource_trace":
        from .fmv_resource_trace import validate,capture as capture_trace
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"]:raise DebugError("Instrumented XBE changed")
        _,_,hooks=validate(x,d)
        def verify_trace():
            if any(read(va,len(h))!=h for va,h in hooks) or read(d["cave"],len(stub))!=stub:
                raise DebugError("FMV resource trace hook differs")
        verify_trace();result=capture_trace(read,d["storage"]);verify_trace()
        return {"schema":"xbetune-stage-sample-v1","source_sha256":d["source_sha256"],
                "patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),**result}
    if d["mode"]=="fmv_combined_observation":
        from .fmv_combined_observation import validate,capture as capture_fmv
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"]:raise DebugError("Instrumented XBE changed")
        _,_,other=validate(x,d)
        def verify_fmv():
            if read(d["call"],len(hook))!=hook or read(d["cave"],len(stub))!=stub or read(d["copy_call"],len(other))!=other:
                raise DebugError("Paired FMV hook differs")
        verify_fmv();result=capture_fmv(read,d["storage"]);verify_fmv()
        return {"schema":"xbetune-stage-sample-v1","source_sha256":d["source_sha256"],
                "patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),**result}
    if d["mode"]=="surface_observation":
        from .surface_runtime_probe import capture as capture_surface
        result=capture_surface(read,d["storage"],d["surface_kind"])
        if read(d["call"],len(hook))!=hook or read(d["cave"],len(stub))!=stub:
            raise DebugError("Surface observation hook changed during capture")
        return {"schema":"xbetune-stage-sample-v1","source_sha256":d["source_sha256"],
                "patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),
                "mode":"surface_observation",**result}
    if d["mode"] in ("memory_pair","memory_trace","memory_ledger"):
        from .runtime_graphics import _rel32
        from .paired_memory_probe import probe_blobs
        trace="ledger" if d["mode"]=="memory_ledger" else d["mode"]=="memory_trace"
        offset=len(probe_blobs(d["cave"],d["slot"],d["release_slot"],d["storage"],d["ordinal"],trace)[0])
        expected=b"\xe8"+_rel32(d["release"],d["cave"]+offset)+b"\x90"
        if read(d["release"],6)!=expected:raise DebugError("Running title does not contain the exact release hook")
        if trace=="ledger":
            from .memory_ledger import capture as capture_ledger
            return {"schema":"xbetune-stage-sample-v1","patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),"mode":"memory_ledger","allocator_ordinal":d["ordinal"],**capture_ledger(read,d["storage"])}
        if trace:
            from .memory_event_trace import capture as capture_trace
            return {"schema":"xbetune-stage-sample-v1","patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),"mode":"memory_trace","allocator_ordinal":d["ordinal"],**capture_trace(read,d["storage"])}
        entered,last,returned,failed,releases=struct.unpack("<IIIII",read(d["storage"],20))
        return {"schema":"xbetune-stage-sample-v1","patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),"mode":"memory_pair","allocator_ordinal":d["ordinal"],"entered":entered,"last_request_bytes":last,"returned":returned,"null_returns":failed,"release_entries":releases,"interpretation":"Independent selected call-site counters; release entries are not completed frees, and counts cannot establish live bytes or leaks."}
    if d["mode"]=="physical_pages":
        from .physical_pages_probe import capture as capture_pages
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"] or read(d["call"]-15,21)!=x.read_va(d["call"]-15,21):
            raise DebugError("Running statistics initialization does not match")
        return {"schema":"xbetune-stage-sample-v1","source_sha256":d["source_sha256"],"patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),"mode":"physical_pages",**capture_pages(read,d["storage"])}
    if d["mode"]=="arena_multi":
        from .arena_multi import capture as capture_multi,validate
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"]:raise DebugError("Instrumented XBE changed")
        _,_,sig=validate(x,d)
        if any(read(va,len(raw))!=raw for va,raw in sig):raise DebugError("Running multi-writer arena code does not match")
        return {"schema":"xbetune-stage-sample-v1","patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),"mode":"arena_multi",**capture_multi(read,d["storage"],d["capacity"],len(d["writers"]))}
    if d["mode"]=="arena_highwater":
        from .arena_highwater import capture as capture_highwater,validate
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"]:raise DebugError("Instrumented XBE changed")
        _,_,sig=validate(x,d)
        if any(read(va,len(raw))!=raw for va,raw in sig):raise DebugError("Running arena code does not match")
        return {"schema":"xbetune-stage-sample-v1","patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),"mode":"arena_highwater",**capture_highwater(read,d["storage"],d["capacity"])}
    if d["mode"]=="reservation_outcome":
        from .reservation_probe import capture as capture_reservation
        return {"schema":"xbetune-stage-sample-v1","patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),**capture_reservation(read,d["storage"],recovery="release_slot" in d)}
    if d["mode"]=="allocation_order_trace":
        from .allocation_order_probe import capture as capture_order,validate
        x=Xbe.load(str(Path(path).with_name(d["output_filename"])))
        if x.sha256()!=d["patched_sha256"]:raise DebugError("Instrumented XBE changed")
        _,_,other=validate(x,d)
        if read(d["later"],len(other))!=other:raise DebugError("Running title lacks second allocation hook")
        track="release" in d
        if track:
            expected=x.read_va(d["release"],6)
            if read(d["release"],6)!=expected:raise DebugError("Running title lacks matching release hook")
        return {"schema":"xbetune-stage-sample-v1","patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),**capture_order(read,d["storage"],track_release=track,pressure_ordinal=d["later_ordinal"] if "stats_slot" in d else None)}
    if d["mode"]=="allocation_pressure":
        from .allocation_pressure import capture as capture_pressure
        return {"schema":"xbetune-stage-sample-v1","patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),"mode":"allocation_pressure","allocator_ordinal":d["ordinal"],**capture_pressure(read,d["storage"],d["ordinal"])}
    if d["mode"]=="allocation":
        entered,last,returned,failed=struct.unpack("<IIII",read(d["storage"],16))
        return {"schema":"xbetune-stage-sample-v1","patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),"mode":"allocation","allocator_ordinal":d["ordinal"],"entered":entered,"last_request_bytes":last,"returned":returned,"null_returns":failed,"interpretation":"Independent counters; null return is observed allocation failure, not proof of low total RAM."}
    n=4 if d["mode"]=="counter" else 12
    raw=read(d["storage"],n)
    values=struct.unpack("<"+"I"*(n//4),raw)
    result={"schema":"xbetune-stage-sample-v1","patched_sha256":d["patched_sha256"],"utc":datetime.now(timezone.utc).isoformat(),
            "mode":d["mode"],"entered":values[0],"returned":values[1] if n==12 else None,
            "last_hresult":values[2] if n==12 and values[1] else None,
            "interpretation":"Call reached" if values[0] else "No observed call; not proof of boot failure"}
    return result
