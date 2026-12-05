"""Read back existing reviewed runtime-INI probes through bounded XBDM reads.

Supports existing exported runtime-probe.json bundles. No arbitrary address
entry, new injection, game modification, or claim of full image attestation.
"""
import hashlib
import json
import re
import struct
from pathlib import Path
from datetime import datetime, timezone
from . import runtime_config as R, hardware_config as H, patch_config as P
from .runtime_inject import trampoline, SCRATCH, PATH_CAPACITY
from .runtime_io import REQUIRED
from .xbdm_reader import DebugError
from .xbe import Xbe


def _span(x, va, n, executable):
    if type(va) != int or not 0x10000 <= va < 0x80000000 or not 0 < n <= 4096 or va+n > 0x80000000:
        raise DebugError("Invalid runtime probe address")
    sec = x.section_of_va(va)
    if (sec is None or va+n > sec.vaddr+min(sec.vsize, sec.raw_size) or not sec.flags&2
            or bool(sec.executable) != executable or (not executable and not sec.writable)):
        raise DebugError("Probe span is not in expected preloaded file-backed section")
    data = x.read_va(va,n)
    if data is None or len(data)!=n:
        raise DebugError("Probe span is not file backed")
    return data


def load(path):
    p=Path(path)
    if p.name!="runtime-probe.json" or p.is_symlink() or not p.is_file() or p.stat().st_size>256*1024:
        raise DebugError("Select a trusted exported runtime-probe.json")
    m=json.loads(p.read_text(encoding="utf-8"))
    if m.get("schema")!="xbetune-runtime-probe-v1" or m.get("reviewed_hook") is not True:
        raise DebugError("Unsupported or unreviewed runtime probe")
    d=m["configuration"];blob=R.encode(d)
    source=P.hash_value(m["source_sha256"])
    patched=P.hash_value(m["patched_sha256"])
    version=m.get("standard_debug_version",0)
    scratch_bytes=R.STANDARD_STREAM_SCRATCH if version in (2,3,4,5) else SCRATCH
    if d["source_sha256"]!=source or m.get("scratch_bytes")!=scratch_bytes:
        raise DebugError("Runtime manifest identity differs")
    xfile=p.parent
    for part in d["path"].split("/"):
        xfile=xfile/part
        if xfile.is_symlink():raise DebugError("Linked runtime artifact refused")
    if not xfile.is_file() or xfile.stat().st_size>64*1024*1024:
        raise DebugError("Matching local exported XBE required")
    x=Xbe.load(str(xfile))
    if x.sha256()!=patched:raise DebugError("Exported XBE checksum differs")
    state,call,code,target=(m[k] for k in ("state_va","call_va","code_va","original_call_target"))
    timing="timing_va" in m
    standard=version in (1,2,3,4,5)
    if "standard_debug_version" in m and not standard:raise DebugError("Unsupported standard debug ABI")
    memory="memory_success_va" in m
    if standard and (timing or not memory):raise DebugError("Invalid standard diagnostic capabilities")
    if timing and memory:raise DebugError("Unsupported combined runtime probe")
    if d["patch_id"]!=("hardware-profile" if timing or standard else "diagnostic-config") or m.get("diagnostic_only") is not (not timing):
        raise DebugError("Runtime probe kind differs")
    if state%4 or m.get("load_success_va")!=state+8 or m.get("ini_bytes_va" if standard else "timing_value_va" if timing else "enabled_va")!=state+4:
        raise DebugError("Runtime state layout differs")
    prefix=56 if version==4 else 52 if version in (3,5) else 48 if standard else 24 if memory else 12
    if version in (3,4,5) and m.get("overlay_enabled_va")!=state+48:raise DebugError("Invalid overlay gate layout")
    if version==4 and m.get("overlay_metrics_va")!=state+52:raise DebugError("Invalid overlay metric layout")
    if standard and (m.get("telemetry_bytes")!=prefix or any(m.get(k)!=state+v for k,v in (("hardware_values_va",24),("ini_crc32_va",40),("debug_magic_va",44)))):
        raise DebugError("Standard diagnostic layout differs")
    if memory and any(m.get(k)!=state+v for k,v in (("memory_success_va",12),("total_pages_va",16),("available_pages_va",20))):
        raise DebugError("Memory telemetry layout differs")
    if _span(x,state,prefix+len(blob),False)!=bytes(prefix)+blob:
        raise DebugError("Baked descriptor or initial storage differs")
    hook=_span(x,call,5,True)
    if hook!=b"\xe8"+struct.pack("<i",code-call-5):raise DebugError("Runtime call does not target probe")
    _span(x,target,1,True)
    slots={}
    for key,ordinal in {**REQUIRED,**({"query_memory":181} if memory else {})}.items():
        matches=[va for va,v in x.kernel_imports.items() if v==ordinal]
        if len(matches)!=1:raise DebugError("Kernel import identity is ambiguous")
        slots[key]=matches[0]
    timing_va=m.get("timing_va");original=m.get("timing_original_hz")
    if timing:
        if timing_va%4 or original not in (733000000,733333333) or _span(x,timing_va,4,False)!=struct.pack("<I",original):
            raise DebugError("Original timing divisor differs")
        if _span(x,m["timing_read_va"],6,True)!=b"\xf7\x35"+struct.pack("<I",timing_va):
            raise DebugError("Reviewed timing consumer differs")
    stub=_span(x,code,256,True)
    # Recover the linked entry only by reconstructing the exact known
    # trampoline, not by accepting a user-specified memory signature.
    path_va=state+((prefix+len(blob)+15)&~15)
    scratch_va=path_va+PATH_CAPACITY
    candidates=[]
    for i in range(252):
        if stub[i]!=0xe8:continue
        entry=code+i+5+struct.unpack_from("<i",stub,i+1)[0]
        if not code+256<=entry<code+256+16384:continue
        try:
            _span(x,entry,1,True)
            expected=trampoline(code,target,entry,slots,state,state+prefix,len(blob),
                                path_va,scratch_va,timing_va,original,memory,scratch_bytes)
        except (ValueError,OverflowError,struct.error):continue
        if len(expected)<=256 and stub==expected+b"\xcc"*(256-len(expected)):
            candidates.append(entry)
    if len(candidates)!=1:raise DebugError("Unrecognized runtime trampoline")
    signatures=[(call,hook),(code,stub),(state+prefix,blob)]
    if timing:signatures.append((m["timing_read_va"],_span(x,m["timing_read_va"],6,True)))
    if standard:
        n=m.get("code_bytes")
        if type(n)!=int or not 256<n<=16640:raise DebugError("Invalid standard diagnostic code size")
        body=b"".join(_span(x,code+i,min(4096,n-i),True) for i in range(0,n,4096))
        if hashlib.sha256(body).hexdigest()!=m.get("code_sha256"):raise DebugError("Standard diagnostic code hash differs")
        # Check the full linked code in live memory, in bounded chunks.
        signatures[1]=(code,body)
    return m,signatures,prefix


def decode_state(raw,timing=False,memory=False,divisor=None,standard=False,standard_version=1):
    expected=56 if standard and standard_version==4 else 52 if standard and standard_version in (3,5) else 48 if standard else 24 if memory else 12
    if len(raw)!=expected:raise DebugError("Short runtime state")
    state,value,success,*extra=struct.unpack("<"+"I"*(expected//4),raw)
    if state not in (0,1,2) or success not in (0,1):raise DebugError("Unrecognized runtime state")
    out={"state":("not_started","initializing","complete")[state],
         "runtime_load_success":None,"diagnostic_enabled":None,
         "effective_timing_divisor_hz":None,"timing_correction_applied":None,
         "kernel_memory_at_initialization":None}
    if state!=2:return out
    if standard:
        ok,total,available,cpu,ram,gpu,mode,crc,magic=extra[:9]
        capacity=R.STANDARD_STREAM_MAX_BYTES if standard_version in (2,3,4,5) else R.CURRENT_READER_BYTES
        expected_magic={1:0x31444258,2:0x32444258,3:0x33444258,4:0x34444258,5:0x35444258}.get(standard_version)
        if standard_version in (3,4,5):
            enabled=extra[9]
            if enabled not in ((0,1,2) if standard_version==5 else (0,1)) or (enabled and not success):raise DebugError("Invalid overlay visibility state")
            out["diagnostic_enabled"]=bool(enabled)
            out["overlay_enabled_at_startup"]=bool(enabled)
            if standard_version==5:out["overlay_mode_at_startup"]=enabled
        if standard_version==4:
            from .overlay_metrics import decode_mask
            mask=extra[10]
            if mask>63 or (mask and not success):raise DebugError("Invalid runtime metric mask")
            out["overlay_metrics_at_startup"]=decode_mask(mask)
        if magic!=expected_magic or not 0<=value<=capacity or (not value and (crc or success)):
            raise DebugError("Invalid standard diagnostic state")
        profile=H.validate(dict(cpu_hz=cpu,ram_mb=ram,gpu_hz=gpu,timing_mode=mode))
        if not success and profile!=H.stock():raise DebugError("Invalid standard fallback profile")
        if H.effective(profile)!=profile:raise DebugError("Unresolved standard profile")
        out.update(runtime_load_success=bool(success),ini_bytes_read=value,ini_crc32=("%08x"%crc) if value else None,
                   parsed_hardware_profile=profile,profile_source="ini" if success else "stock_fallback",
                   actual_hardware_measured=False)
    elif timing:
        if type(divisor)!=int or not 0<=divisor<=0xffffffff:raise DebugError("Invalid live timing slot")
        if success and (not 100000000<=value<=2000000000):raise DebugError("Invalid timing probe value")
        out.update(timing_correction_applied=bool(success),effective_timing_divisor_hz=divisor,
                   requested_correction_hz=value if success else None,
                   runtime_load_success=None,
                   timing_slot_matches_applied_request=(divisor==value) if success else None)
    else:
        if value not in (0,1) or (not success and value):raise DebugError("Invalid diagnostic flag")
        out.update(runtime_load_success=bool(success),diagnostic_enabled=bool(value))
    if memory or standard:
        ok,total,available=extra[:3]
        if ok not in (0,1) or (ok and not 0<total<=65536) or available>total or (not ok and (total or available)):
            raise DebugError("Invalid kernel memory sample")
        if ok:out["kernel_memory_at_initialization"]={"total_pages":total,"available_pages":available,
                     "total_mib":total/256,"available_mib":available/256}
    return out


def capture(path,monitor):
    m,signatures,size=load(path)
    d=m["configuration"];timing="timing_va" in m;standard=size in (48,52,56);memory=size in (24,48,52,56)
    loaded=monitor.running_image()
    remote_path=R.resolve_ini(d,loaded)
    regions=monitor.readable_regions()
    def read(va,n):
        return b"".join(monitor.read_probe_bytes(va+i,min(64,n-i),regions) for i in range(0,n,64))
    def verify():
        if any(read(va,len(raw))!=raw for va,raw in signatures):
            raise DebugError("Running title does not match the local reviewed runtime probe")
    verify()
    # Read the bounded live state twice, independent of disk contents.
    def sample():
        raw=read(m["state_va"],size)
        divisor=struct.unpack("<I",read(m["timing_va"],4))[0] if timing else None
        return raw,divisor
    first=sample()
    if first!=sample():raise DebugError("Runtime state changed during capture; retry")
    measured=decode_state(first[0],timing,memory,first[1],standard=standard,standard_version=m.get("standard_debug_version",1))
    verify()
    if monitor.running_image().casefold()!=loaded.casefold():raise DebugError("Running title changed")
    # Retrieval is last: a monitor refusing getfile may close the transport.
    # Preserve actual probe state even when the file is missing/unavailable.
    disk={"status":"unavailable","ini_sha256":None,"exported_revision_matches":None,"declared_hardware":None,"declared_enabled":None}
    try:
        data=monitor.read_xbetune_ini(remote_path)
        if monitor.running_image().casefold()!=loaded.casefold():raise DebugError("Running title changed")
    except (OSError,DebugError) as exc:
        if "Running title changed" in str(exc):raise
    else:
        digest=hashlib.sha256(data).hexdigest()
        disk.update(status="retrieved",ini_sha256=digest,ini_bytes=len(data),
                    exported_revision_matches=digest==m.get("ini_sha256"))
        capacity=R.STANDARD_STREAM_MAX_BYTES if m.get("standard_debug_version") in (2,3,4,5) else R.CURRENT_READER_BYTES
        if len(data)>capacity:
            disk["reference_reader_status"]="exceeds_current_capacity"
        elif timing or standard:
            resolved=H.resolve(data,d["section"])
            disk["reference_reader_status"]=resolved["source"]
            if resolved["source"]=="ini":disk["declared_hardware"]=H.read_values(data,d["section"])
            if m.get("standard_debug_version") in (3,4,5):
                try:
                    parser=P.parser();parser.optionxform=str;parser.read_string(data.decode("ascii"))
                    flag=parser.get(d["section"],"overlay_enabled",fallback="")
                    if parser.defaults() or flag not in (("0","1","2") if m.get("standard_debug_version")==5 else ("0","1")):raise ValueError()
                    disk["declared_overlay_enabled"]=int(flag)
                    if m.get("standard_debug_version")==4:
                        from .overlay_metrics import parse_fields
                        disk["declared_overlay_metrics"]=parse_fields(parser[d["section"]])
                except (ValueError,UnicodeError,KeyError,__import__("configparser").Error):
                    disk["declared_overlay_enabled"]=None
        else:
            try:
                parser=P.parser();parser.optionxform=str;parser.read_string(data.decode("ascii"))
                value=parser.get(d["section"],"enabled",fallback="")
                if parser.defaults() or value not in ("0","1"):raise ValueError()
                disk.update(declared_enabled=int(value),reference_reader_status="valid_diagnostic_declaration")
            except (ValueError,UnicodeError,KeyError, __import__("configparser").Error):
                disk["reference_reader_status"]="invalid_or_missing_section"
    if standard and disk["status"]=="retrieved" and measured.get("ini_bytes_read"):
        import zlib
        disk["matches_runtime_length_and_crc32"]=(len(data)==measured["ini_bytes_read"] and ("%08x"%(zlib.crc32(data)&0xffffffff))==measured["ini_crc32"])
    return {"schema":"xbetune-runtime-readback-v1","utc":datetime.now(timezone.utc).isoformat(),
            "environment":"original_xbox","source_sha256":m["source_sha256"],"patched_sha256":m["patched_sha256"],
            "relative_xbe":d["path"],"ini_name":d["ini_name"],"runtime_section":d["section"],
            "disk_configuration":disk,"observed_runtime":measured,
            "live_probe_signatures_matched":True,"full_running_image_hash_verified":False,
            "loaded_ini_hash_verified":False,"actual_cpu_frequency_hz":None,
            "actual_gpu_frequency_hz":None,"native_resolution_verified":False,
            "hardware_validation":"operator_initiated_readback_not_general_compatibility"}
