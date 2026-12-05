"""Describe the active control separately from the prepared drawing candidate."""
from .patch import PatchError

def describe(current,manifest,pending=None,pending_manifest=None,results=()):
    control=manifest.get("diagnostic_control") or {}
    info=(pending_manifest or {}).get("testing_overlay") or {}
    key=str(current.get("key",""))
    if key.startswith("overlay:"):
        info=manifest.get("testing_overlay") or {}
        lines=["Current test: drawing-enabled overlay." if info.get("startup_mode",1) else "Current test: overlay starts hidden; remote enable required.",
               "Overlay code and data are installed. Runtime execution and visibility are not yet verified."]
    elif control.get("kind")=="storage":
        lines=["Current test: expanded storage only.", "No overlay code or drawing is active. Normal game output is expected."]
    elif control.get("kind")=="hook":
        lines=["Current test: presentation hook "+str(control.get("index"))+".", "One presentation trampoline is installed; drawing is disabled."]
    else:return []
    lines.append("Current XBE: "+str(current.get("sha256",""))[:12])
    if pending and control:
        if (pending_manifest or {}).get("patched_sha256")!=pending.get("sha256") or control.get("overlay_sha256")!=pending.get("sha256") or info.get("parent_sha256")!=control.get("parent_sha256"):
            raise PatchError("Prepared overlay identity differs")
        lines.append("Drawing-enabled candidate prepared separately; not the current test.")
        lines.append("Prepared XBE: "+pending["sha256"][:12])
    if info:
        if info.get("workspace_bytes"):lines.append("Reserved RX/RW workspace: "+str(info["workspace_bytes"]//1024)+" KiB.")
        lines.append("Overlay payload: "+str(info.get("code_bytes","unknown"))+" code bytes, "+str(info.get("state_bytes","unknown"))+" data bytes.")
        hooks=info.get("presentation_hook_count",1)
        lines.append("Presentation hooks in drawing candidate: "+str(hooks)+".")
        if info.get("heartbeat"):lines.append("PC debugger connection indicator included in drawing candidate.")
        if info.get("draw_after_hook_entries"):lines.append("Drawing starts after "+str(info["draw_after_hook_entries"])+" selected hook entries, not a fixed time.")
        if control:
            done=[r for r in results if (r.get("diagnostic_control") or {}).get("overlay_sha256")==control.get("overlay_sha256") and r.get("outcome")=="works"]
            n=hooks+(1 if info.get("workspace_bytes") else 0)
            count=len({((r.get("diagnostic_control") or {}).get("kind"),(r.get("diagnostic_control") or {}).get("index")) for r in done})
            lines.append("Compatibility controls reported working: "+str(count)+" of "+str(n)+".")
    if control:lines.append("If the game runs normally, select Something worked to continue. No overlay is expected during this control.")
    return lines

def from_session(folder,s):
    from . import auto_pipeline as A
    c=s["current"];_,m=A.current_manifest(folder,s)
    pending=s.get("qualification_overlay")
    if pending:
        _,pm=A.current_manifest(folder,{**s,"current":pending})
    else:pm=None
    return describe(c,m,pending,pm,s.get("qualification_results",[]))
