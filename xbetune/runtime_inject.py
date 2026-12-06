"""Research-only INI diagnostic payload injector.

Requires a locally compiled, trusted runtime source and explicit reviewed
initialization CALL and executable cave. Extends only a safe final writable
section or uses explicitly reserved fixture storage. Never selected automatically for a retail game yet.
"""
import hashlib,json,shutil,struct,subprocess,tempfile
from pathlib import Path
from . import runtime_io as I,runtime_config as R,patch_config as C
from .runtime_graphics import Code,checked_session,expand_tail,u32
from .adaptive_graphics import _space,_rel32
from .patch import Recipe,PatchError
from .xbe import Xbe

SCRATCH=R.CURRENT_READER_BYTES+1
PATH_CAPACITY=2049
PATCH_ID="diagnostic-config"

def compile_payload(base,source=None,entry_name="xbt_load_enabled"):
    """Link trusted repository C source at its actual candidate address."""
    if not 0x10000<=base<0x7fff0000:raise PatchError("Invalid runtime link address")
    if entry_name not in ("xbt_load_enabled","xbt_load_timing_hz","xbt_load_enabled_and_memory","xbt_load_standard_debug","xbt_load_standard_debug_stream","xbt_load_standard_debug_overlay","xbt_load_standard_debug_metrics","xbt_load_standard_debug_mode","xbt_native_overlay","xbt_native_overlay_selftest","xbt_native_yuy2","xbt_native_live_tick","xbt_native_metrics_tick","xbt_native_metrics_resolved_tick","xbt_offline_event"):raise PatchError("Unknown runtime entry")
    from . import runtime_payload_bundle as B
    # CI builds the trusted relocatable bundle before packaging. Explicit
    # developer source overrides keep the independent native linker path.
    if source is None and B.BUNDLE.exists() and base%B.ALIGNMENT==0:
        try:return B.load(B.BUNDLE,entry_name,base,source=B.SOURCE)
        except (OSError,ValueError,TypeError,KeyError) as exc:raise PatchError("Packaged runtime payload refused: "+str(exc)) from exc
    if getattr(__import__("sys"),"frozen",False):
        raise PatchError("Packaged runtime payload unavailable or link address is not 256-byte aligned")
    source=Path(source) if source else Path(__file__).resolve().parents[1]/"runtime"/"ini_reader.c"
    tools={k:shutil.which(k) for k in ("gcc","ld","objcopy","nm")}
    if not all(tools.values()) or not source.is_file():raise PatchError("Linux i386 compiler and trusted runtime source required")
    with tempfile.TemporaryDirectory(prefix="xbt-link-") as t:
        root=Path(t);obj=root/"reader.o";elf=root/"reader.elf";raw=root/"reader.bin";script=root/"reader.ld"
        script.write_text(f"ENTRY({entry_name})\nSECTIONS {{ . = 0x{base:x}; .text : {{ *(.text*) }} .rodata : {{ *(.rodata*) }} /DISCARD/ : {{ *(.comment) *(.note*) *(.eh_frame*) }} }}\n",encoding="ascii")
        def run(args):
            try:return subprocess.check_output(args,stderr=subprocess.STDOUT,timeout=30,text=True)
            except (OSError,subprocess.SubprocessError) as exc:raise PatchError("Runtime payload compilation/linking failed: "+str(exc)) from exc
        run([tools["gcc"],"-m32","-ffreestanding","-fno-stack-protector","-fno-pic","-fno-pie","-fno-asynchronous-unwind-tables","-fno-unwind-tables","-Os","-ffunction-sections","-fdata-sections","-Wall","-Wextra","-Werror","-c",str(source),"-o",str(obj)])
        run([tools["ld"],"-m","elf_i386","--gc-sections","-T",str(script),"-o",str(elf),str(obj)])
        run([tools["objcopy"],"-O","binary",str(elf),str(raw)])
        symbols=[int(x.split()[0],16) for x in run([tools["nm"],"-n",str(elf)]).splitlines() if len(x.split())==3 and x.split()[2]==entry_name]
        code=raw.read_bytes()
        if len(symbols)!=1 or not 0<len(code)<=16384 or not base<=symbols[0]<base+len(code):raise PatchError("Invalid linked runtime payload")
        return code,symbols[0]

def trampoline(va,target,entry,slots,storage,blob_va,blob_len,path_va,scratch_va,timing_va=None,timing_original=None,memory_telemetry=False,scratch_bytes=SCRATCH):
    c=Code(va)
    # preserve flags, all GPRs and x87/MMX/SSE state; align FXSAVE area.
    c.emit(b"\x9c\x60\x31\xc0\xb9\x01\x00\x00\x00")
    c.emit(b"\xf0\x0f\xb1\x0d"+u32(storage)) # cmpxchg state,1
    c.jump(b"\x0f\x85","done")
    c.emit(b"\x89\xe5\x83\xe4\xf0\x81\xec\x00\x02\x00\x00\x0f\xae\x04\x24")
    # struct xbt_kernel on stack: image/open/read/close/irql, each
    # pointer read from its resolved kernel thunk, not a fixed VA.
    if memory_telemetry:c.emit(b"\xff\x35"+u32(slots["query_memory"]))
    for k in ("irql","close","read","open","image"):c.emit(b"\xff\x35"+u32(slots[k]))
    c.emit(b"\x89\xe3\xfc")
    for v in (storage+4,scratch_bytes,scratch_va,PATH_CAPACITY,path_va,blob_len,blob_va):
        c.emit(b"\x68"+u32(v))
    c.emit(b"\x53")
    c.emit(b"\xe8"+_rel32(va+len(c.data),entry))
    c.emit(b"\x83\xc4"+bytes([56 if memory_telemetry else 52])+b"\xa3"+u32(storage+8))
    if timing_va is not None:
        # Only publish at an exact reviewed original data slot, and only
        # if the valid explicit mode requested a correction. If another
        # initializer already changed the slot, leave that value alone.
        c.emit(b"\x85\xc0")
        c.jump(b"\x0f\x84","timing_done")
        c.emit(b"\x81\x3d"+u32(timing_va)+u32(timing_original))
        c.jump(b"\x0f\x85","timing_conflict")
        c.emit(b"\xa1"+u32(storage+4)+b"\xa3"+u32(timing_va))
        c.jump(b"\xe9","timing_done")
        c.label("timing_conflict")
        c.emit(b"\xc7\x05"+u32(storage+8)+u32(0))
        c.label("timing_done")
    c.emit(b"\xc7\x05"+u32(storage)+u32(2))
    c.emit(b"\x0f\xae\x0c\x24\x89\xec") # fxrstor; restore stack
    c.label("done")
    c.emit(b"\x61\x9d")
    c.emit(b"\xe9"+_rel32(va+len(c.data),target))
    return c.finish()

def build(xbe,analysis,*,path,ini_name,call_va,cave_va,reviewed=False,source=None,extend_kernel=False,data_header=None,data_va=None,timing_va=None,timing_read_va=None,timing_reviewed=False,relocate_headers=False,import_review=None,memory_telemetry=False,standard_debug=False,workspace_journal=None,ini_overlay=False,metric_controls=False,mode_controls=False):
    if not reviewed:raise PatchError("Explicit review of passive initialization and unused code cave required")
    if xbe.build_type not in ("retail","debug"):raise PatchError("Unsupported XBE build type")
    timing_original=None
    if mode_controls and (not ini_overlay or metric_controls):raise PatchError("Three-mode controls require their own startup ABI")
    if metric_controls and not ini_overlay:raise PatchError("Metric controls require the startup visibility gate")
    if ini_overlay and not standard_debug:raise PatchError("INI overlay gate requires standard startup diagnostics")
    if standard_debug and timing_va is not None:raise PatchError("Passive standard diagnostics and timing correction are separate experiments")
    if standard_debug:memory_telemetry=True
    patch_id="hardware-profile" if standard_debug else PATCH_ID
    if timing_va is not None:
        if not timing_reviewed or timing_read_va is None or timing_va%4:
            raise PatchError("Explicit CPU timing semantics and initialization-order review required")
        sec=xbe.section_of_va(timing_va)
        if sec is None or sec.executable or not sec.flags&2:
            raise PatchError("Timing divisor must be preloaded writable data")
        timing_original=struct.unpack("<I",_space(xbe,timing_va,4,writable=True))[0]
        if timing_original not in (733333333,733000000):
            raise PatchError("Timing divisor must contain exact nominal stock integer Hz")
        if _space(xbe,timing_read_va,6,executable=True)!=b"\xf7\x35"+u32(timing_va):
            raise PatchError("Requires reviewed unsigned DIV of absolute DWORD Hz divisor")
        if timing_read_va not in analysis.xrefs.get(timing_va,[]) or not any(a==timing_read_va and n==6 and mn=="div" for a,n,mn,_ in analysis.disasm_function(timing_read_va)):
            raise PatchError("Timing divisor requires decoded direct reference")
        if any(timing_va<a+4 and a<timing_va+4 for a in xbe.kernel_imports):
            raise PatchError("Timing divisor overlaps kernel imports")
        patch_id="hardware-profile"
    elif timing_read_va is not None or timing_reviewed:
        raise PatchError("Incomplete timing review")
    info=I.inspect(xbe,path,ini_name,patch_id)
    original=xbe
    if workspace_journal is not None:
        # Preserve the original identity when an independently verified
        # Xploder workspace was allocated before this reviewed injection.
        from .xploder_adapter import restore as undo,validate,WORKSPACE_SECTION_BYTES,WORKSPACE_BYTES
        if not standard_debug or any((extend_kernel,relocate_headers,import_review is not None,data_header is not None,timing_va is not None)) or cave_va is None or data_va is None:
            raise PatchError("Shared workspace requires separate reviewed passive code and data placements")
        original=Xbe(undo(bytes(xbe.data),workspace_journal));validate(xbe)
        if (len(xbe.data)-len(original.data) not in (WORKSPACE_SECTION_BYTES,WORKSPACE_BYTES) or xbe.num_sections!=original.num_sections+2
            or [(v.name,v.flags) for v in xbe.sections[-2:]]!=[(".xbtcod",6),(".xbtdat",3)]
            or sum(v.vsize for v in xbe.sections[-2:])!=len(xbe.data)-len(original.data)
            or xbe.section_of_va(cave_va)!=xbe.sections[-2] or xbe.section_of_va(data_va)!=xbe.sections[-1]):
            raise PatchError("Shared workspace mapping differs")
        if any(xbe.section_bytes(v)!=original.section_bytes(w) for v,w in zip(xbe.sections,original.sections)):
            raise PatchError("Shared workspace changed original section bytes")
        info["descriptor"]=I.inspect(original,path,ini_name,patch_id)["descriptor"]
    if memory_telemetry and timing_va is not None:raise PatchError("Memory diagnostic and timing experiment are separate")
    required=list(I.REQUIRED.values())+([181] if memory_telemetry else [])
    import_plan=None
    if import_review is not None and (not relocate_headers or extend_kernel):
        raise PatchError("Import relocation requires independent sections, not in-place extension")
    if (not info["existing_imports_eligible"] or any(v not in xbe.kernel_imports.values() for v in required)) and extend_kernel:
        from .runtime_structure import extend_imports
        xbe=extend_imports(xbe,analysis,required,reviewed=reviewed)
        current=I.inspect(xbe,path,ini_name,patch_id)
        info={**current,"descriptor":info["descriptor"]}
    if not info["existing_imports_eligible"] and import_review is None:raise PatchError("; ".join(info["missing_or_ambiguous"]))
    header_plan=None
    if relocate_headers:
        if cave_va is not None or data_header is not None or data_va is not None:
            raise PatchError("Relocated header allocation replaces manual code/data locations")
        from .runtime_structure import relocate_section_table,append_section
        xbe,header_plan=relocate_section_table(xbe,analysis,3 if import_review is not None else 2,reviewed=reviewed)
        offset=0
        if import_review is not None:
            from .import_relocation import relocate
            xbe,import_plan=relocate(original,xbe,required,header_plan["metadata_vas"][0],import_review,analysis,reviewed=True)
            current=I.inspect(xbe,path,ini_name,patch_id)
            info={**current,"descriptor":info["descriptor"]}
            if not info["existing_imports_eligible"]:raise PatchError("; ".join(info["missing_or_ambiguous"]))
            offset=1
        xbe,cave_va=append_section(xbe,".xbtcode",8192,header_plan["metadata_vas"][offset],executable=True,reviewed=True)
        data_header=header_plan["metadata_vas"][offset+1]
    elif cave_va is None:raise PatchError("Select reviewed code cave or header relocation")
    if memory_telemetry:
        matches=[a for a,v in xbe.kernel_imports.items() if v==181]
        if len(matches)!=1 or xbe.read_va(matches[0],4)!=u32(0x80000000|181):
            raise PatchError("Memory diagnostic requires exactly one mapped MmQueryStatistics import")
        info["kernel_slots"]["query_memory"]=matches[0]
    old=_space(xbe,call_va,5,executable=True)
    if old[0]!=0xe8 or not any(a==call_va and n==5 and mn=="call" for a,n,mn,_ in analysis.disasm_function(call_va)):
        raise PatchError("Requires decoded direct initialization CALL")
    target=call_va+5+struct.unpack_from("<i",old,1)[0]
    _space(xbe,target,1,executable=True)
    blob=R.encode(info["descriptor"])
    last=max(xbe.sections,key=lambda s:s.vaddr)
    scratch_bytes=R.STANDARD_STREAM_SCRATCH if standard_debug else SCRATCH
    data_prefix=56 if metric_controls else 52 if ini_overlay else 48 if standard_debug else 24 if memory_telemetry else 12
    size=(data_prefix+len(blob)+15)&~15
    if data_va is not None:
        if data_header is not None or data_va%16:raise PatchError("Invalid reserved data storage")
        required=size+PATH_CAPACITY+scratch_bytes
        data_section=xbe.section_of_va(data_va)
        if data_section is None or data_section.executable or not data_section.flags&2 or _space(xbe,data_va,required,writable=True)!=bytes(required):
            raise PatchError("Requires explicitly reviewed zero-filled preloaded writable data storage")
        if any(data_va<a+4 and a<data_va+required for a in xbe.kernel_imports):
            raise PatchError("Reserved data storage overlaps kernel imports")
        if any(data_va<f.va+f.size and f.va<data_va+required for f in analysis.funcs.values()):
            raise PatchError("Reserved data storage overlaps discovered function")
        # The fixture deliberately reads its own diagnostic words. Data
        # references may be present only because this reservation is reviewed.
        expanded,storage=xbe,data_va
    elif data_header is not None:
        from .runtime_structure import append_section
        expanded,storage=append_section(xbe,".xbtdata",size+PATH_CAPACITY+scratch_bytes,data_header,writable=True,reviewed=reviewed)
    else:
        if not last.writable or last.executable:raise PatchError("Final section must be writable non-executable storage")
        expanded,storage=expand_tail(xbe,last.index,size+PATH_CAPACITY+scratch_bytes)
    blob_va=storage+data_prefix;path_va=storage+size;scratch_va=path_va+PATH_CAPACITY
    # Reserve a fixed prefix for the trampoline; link body at actual VA.
    if timing_va is not None and storage<timing_va+4 and timing_va<scratch_va+scratch_bytes:
        raise PatchError("Timing divisor overlaps runtime storage")
    entry_name="xbt_load_standard_debug_mode" if mode_controls else "xbt_load_standard_debug_metrics" if metric_controls else "xbt_load_standard_debug_overlay" if ini_overlay else "xbt_load_standard_debug_stream" if standard_debug else "xbt_load_enabled_and_memory" if memory_telemetry else "xbt_load_timing_hz" if timing_va is not None else "xbt_load_enabled"
    body,entry=compile_payload(cave_va+256,source,entry_name)
    stub=trampoline(cave_va,target,entry,info["kernel_slots"],storage,blob_va,len(blob),path_va,scratch_va,timing_va,timing_original,memory_telemetry,scratch_bytes)
    if len(stub)>256:raise PatchError("Runtime trampoline exceeds reserved prefix")
    code=stub+b"\xcc"*(256-len(stub))+body
    if standard_debug:
        from .diagnostic_budget import estimate
        budget=estimate(len(code),size+PATH_CAPACITY+scratch_bytes)
        if not budget["fits_payload"]:raise PatchError("Standard diagnostics exceed 32 KiB payload budget")
    padding=_space(expanded,cave_va,len(code),executable=True)
    sec=expanded.section_of_va(cave_va)
    if not sec.flags&2 or padding[0] not in (0,0xcc,0x90) or padding!=bytes([padding[0]])*len(padding):
        raise PatchError("Requires uniform file-backed preloaded executable padding")
    lo,hi=cave_va,cave_va+len(code)
    if lo<=target<hi or lo<=xbe.entry_point<hi or lo<call_va+5 and call_va<hi:
        raise PatchError("Runtime code overlaps entry, original call or callee")
    if any(lo<f.va+f.size and f.va<hi for f in analysis.funcs.values()):
        raise PatchError("Runtime code overlaps discovered function")
    if any(lo<=a<hi for a in list(analysis.xrefs)+list(getattr(analysis,"branch_destinations",()))):
        raise PatchError("Runtime code overlaps discovered reference")
    if any(lo<a+4 and a<hi for a in xbe.kernel_imports):raise PatchError("Runtime code overlaps kernel import")
    if timing_read_va is not None and lo<timing_read_va+6 and timing_read_va<hi:raise PatchError("Runtime code overlaps timing consumer")
    data=bytes(data_prefix)+blob
    recipes=[Recipe("runtime-config-data","Baked diagnostic identity",storage,bytes(len(data)),data),
             Recipe("runtime-config-code","Linked diagnostic INI reader",cave_va,padding,code,depends_on=["runtime-config-data"]),
             Recipe("runtime-config-hook","Reviewed initialization CALL",call_va,old,b"\xe8"+_rel32(call_va,cave_va),depends_on=["runtime-config-code"])]
    session=checked_session(expanded,recipes)
    result=bytes(session.xbe.data)
    check=Xbe(result)
    if check.kernel_imports!=xbe.kernel_imports or check.entry_point!=xbe.entry_point:raise PatchError("Original executable identity changed structurally")
    manifest={"schema":"xbetune-runtime-probe-v1","source_sha256":original.sha256(),"patched_sha256":hashlib.sha256(result).hexdigest(),
              "configuration":info["descriptor"],"code_va":cave_va,"call_va":call_va,"original_call_target":target,
              "state_va":storage,"enabled_va":storage+4,"load_success_va":storage+8,
              "scratch_bytes":scratch_bytes,"runtime_verified":False,"reviewed_hook":True,
              "extended_kernel_imports":xbe.kernel_imports!=original.kernel_imports,"new_data_section":data_header is not None,"reserved_data_storage":data_va is not None,
              "diagnostic_only":timing_va is None,"requires_unsigned_xbe_support":True}
    if workspace_journal is not None:manifest["shared_workspace_structural_verified"]=True
    if header_plan is not None:manifest["section_table_copy"]=header_plan
    if import_plan is not None:manifest["import_relocation"]=import_plan
    if memory_telemetry:manifest.update(memory_success_va=storage+12,total_pages_va=storage+16,available_pages_va=storage+20)
    if standard_debug:
        manifest.pop("enabled_va")
        manifest.update(standard_debug_version=5 if mode_controls else 4 if metric_controls else 3 if ini_overlay else 2,diagnostic_budget=budget,ini_bytes_va=storage+4,hardware_values_va=storage+24,ini_crc32_va=storage+40,debug_magic_va=storage+44,
                        telemetry_bytes=data_prefix,code_bytes=len(code),code_sha256=hashlib.sha256(code).hexdigest(),hardware_clock_change=False)
        if ini_overlay:manifest["overlay_enabled_va"]=storage+48
        if metric_controls:manifest["overlay_metrics_va"]=storage+52
    if timing_va is not None:
        manifest.update(timing_va=timing_va,timing_read_va=timing_read_va,timing_original_hz=timing_original,
                        timing_review_required=True,timing_value_va=storage+4,hardware_clock_change=False)
        manifest.pop("enabled_va",None)
    return result,manifest

def export(directory,result,manifest,enabled=1,hardware=None):
    """Separate experimental artifact; original XBE and game are untouched."""
    if type(enabled)!=int or enabled not in ((0,1,2) if manifest.get("standard_debug_version")==5 else (0,1)):raise PatchError("Invalid diagnostic startup mode")
    if hashlib.sha256(result).hexdigest()!=manifest["patched_sha256"]:raise PatchError("Candidate bytes differ")
    d=manifest["configuration"]
    if R.encode(d) not in result:raise PatchError("Candidate has no matching runtime identity")
    folder=Path(directory)
    folder.mkdir(parents=True,exist_ok=False)
    try:
        exe=folder.joinpath(*d["path"].split("/"));exe.parent.mkdir(parents=True,exist_ok=True);exe.write_bytes(result)
        if not manifest["diagnostic_only"] or manifest.get("standard_debug_version") in (1,2,3,4,5):
            from .hardware_config import validate,stock
            values=validate(stock() if hardware is None else hardware)
            from .overlay_metrics import ini_fields
            version=manifest.get("standard_debug_version")
            ini=("["+d["section"]+"]\n"+"".join(k+"="+str(v)+"\n" for k,v in values.items())+(ini_fields(enabled=enabled) if version==4 else "")+(("overlay_enabled="+str(enabled)+"\nruntime_consumer=standard_debug_overlay_v3\n") if version==3 else "# Diagnostic Overlay 0 = None, 1 = Basic, 2 = Advanced\noverlay_enabled = "+str(enabled)+"\nruntime_consumer=standard_debug_mode_v5\n" if version==5 else "runtime_consumer=standard_debug_metrics_v4\n" if version==4 else "runtime_consumer=standard_debug_stream_v2\n" if manifest.get("standard_debug_version")==2 else "runtime_consumer=standard_debug_read_only\n" if manifest.get("standard_debug_version")==1 else "runtime_consumer=reviewed_timing_hz\n")).encode("ascii")
        else:
            if hardware is not None:raise PatchError("Diagnostic probe has no hardware consumer")
            ini=("["+d["section"]+"]\nenabled="+str(enabled)+"\n").encode("ascii")
        (folder/d["ini_name"]).write_bytes(ini)
        (folder/"runtime-probe.json").write_text(json.dumps({**manifest,"ini_sha256":hashlib.sha256(ini).hexdigest()},indent=2),encoding="utf-8")
    except BaseException:
        shutil.rmtree(folder)
        raise
