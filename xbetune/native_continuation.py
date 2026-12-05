"""Guide previously orphaned original-mode native tests; no automatic writes.

Only exact capture results enter session evidence. A private raster or scanout
sample cannot authorize framebuffer writes, heap reductions or native HD.
"""
from pathlib import Path
from .session_log import read_json,append
from .reports import hashval

ORDER=("loader_entry","scanout_observation","private_live_panel")

def pending(folder,s):
    if not folder or s.get("phase")!="prepare" or s.get("hardware",{}).get("environment")!="original_xbox" or s.get("hardware",{}).get("bios")!="Cerbios debug":return None
    if s.get("baseline_overlay_result",{}).get("outcome")!="not_qualified":return None
    if any(h.get("key")!="baseline" for h in s.get("history",[])):return None
    state=s.get("native_continuation") or {}
    if state.get("skipped"):return None
    name=(s.get("last_native_overlay_diagnostic") or {}).get("directory","")
    if not isinstance(name,str) or not name.startswith("xbetune-native-overlay-") or Path(name).name!=name:return None
    root=Path(folder)/name
    if root.is_symlink():return None
    report=read_json(root/"native-overlay-report.json")
    if not report or report.get("source_sha256")!=s.get("source_sha256"):return None
    observed={v.get("patched_sha256") for v in state.get("observations",[])}
    for kind in ORDER:
        for row in report.get("controls",[]):
            if row.get("kind")!=kind or row.get("patched_sha256") in observed:continue
            file=row.get("file","")
            if not isinstance(file,str) or Path(file).name!=file or not file.startswith("native-selftest-") or not hashval(row.get("patched_sha256")):continue
            path=root/file
            descriptor=Path(str(path)+".xbetune-native.json")
            if not path.is_file() or path.is_symlink() or not descriptor.is_file() or descriptor.is_symlink():continue
            return {**row,"path":path}
    return None

def record(folder,s,result):
    row=pending(folder,s)
    if not row or result.get("schema")!="xbetune-native-overlay-observation-v1" or result.get("kind")!=row["kind"] or result.get("patched_sha256")!=row["patched_sha256"] or result.get("source_sha256")!=row.get("source_sha256") or result.get("running_disk_identity_verified") is not True or result.get("live_hook_and_payload_verified") is not True:return False
    from .auto_pipeline import save
    from .session_log import safe
    evidence=safe(result)
    if row["kind"]=="private_live_panel":
        evidence["clock_import_present"]=row.get("clock_import_present") is True
        evidence["memory_imports_present"]=row.get("memory_imports_present") is True
    s.setdefault("native_continuation",{}).setdefault("observations",[]).append(evidence)
    append(folder,"native_continuation_observed",observation=evidence)
    save(folder,s)
    return True

def skip(folder,s):
    from .auto_pipeline import save
    s.setdefault("native_continuation",{})["skipped"]=True
    append(folder,"native_continuation_skipped")
    save(folder,s)

def baseline_metrics(s):
    """Expose only instrumented, identity-checked observations, never inferred RAM savings."""
    rows=(s.get("native_continuation") or {}).get("observations",[])
    row=next((v for v in reversed(rows) if v.get("kind")=="private_live_panel" and v.get("private_panel_rendered") is True and v.get("running_disk_identity_verified") is True and v.get("live_hook_and_payload_verified") is True),None)
    if not row:return {}
    out={"scope":"instrumented_original_sample","reclaimed_bytes_verified":False}
    if row.get("clock_import_present") is True:
        v=row.get("presentation_calls_per_second")
        if type(v)==int and 0<v<=999:out["presentation_calls_per_second"]=v
    if row.get("memory_imports_present") is True:
        total=row.get("total_ram_mib");free=row.get("free_ram_mib");minimum=row.get("minimum_free_ram_mib")
        if type(total)==int and total==s.get("hardware",{}).get("ram_mb") and type(free)==int and type(minimum)==int and 0<=minimum<=free<=total:
            out.update(free_ram_mib=free,minimum_free_ram_mib=minimum,total_ram_mib=total)
    return out
