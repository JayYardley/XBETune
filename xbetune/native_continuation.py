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
    s.setdefault("native_continuation",{}).setdefault("observations",[]).append(safe(result))
    append(folder,"native_continuation_observed",observation=result)
    save(folder,s)
    return True

def skip(folder,s):
    from .auto_pipeline import save
    s.setdefault("native_continuation",{})["skipped"]=True
    append(folder,"native_continuation_skipped")
    save(folder,s)
