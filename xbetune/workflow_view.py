"""Presentation-only helpers for the automatic testing workflow."""
from pathlib import Path
from .localization import tr

CHECKS=(
    ("startup","Boot and opening logos","startup"),
    ("intro","Intro video and audio sync","intro"),
    ("menu","Menus, text and navigation","menu"),
    ("gameplay","Gameplay, camera, HUD and controls","gameplay"),
    ("stress","Busy scene, effects, speed and smoothness","cinematic_or_stress"),
    ("fmv","Cinematic playback and return to gameplay","after_fmv"),
    ("transition","Level transition or checkpoint reload","transition"),
)

def transfer_location(folder,current):
    directory=Path(folder)/current["directory"]
    if current.get("disc"):
        image=directory/current["disc"]
        if not image.is_file():raise ValueError("Test image unavailable")
        return image.parent
    if current.get("incremental"):location=directory/"changes"
    elif current.get("game_folder") or str(current.get("key","")).startswith("multi:"):
        location=directory/(current.get("game_folder") or "game")
    else:location=directory
    if not location.is_dir():raise ValueError("Transfer payload unavailable")
    return location

def current_details(folder,s,title,description,delivery):
    lines=[title]+[v.strip() for v in description.splitlines() if v.strip()]
    c=s.get("current") or {}
    if delivery:lines.append(delivery)
    if c.get("media_note"):lines.append(tr("Media: ")+str(c["media_note"]))
    if c.get("author"):lines.append(tr("Patch source: ")+str(c["author"]))
    if s.get("phase") in ("prepare","test","complete","blocked","exhausted"):
        from .online_safety import WARNING
        lines.append(tr(WARNING))
    if c and c.get("directory"):
        from .patch_summary_ui import extract
        try:
            for name,target,rows,h in extract(Path(folder)/c["directory"],s):
                lines.append(f"{name} · {len(rows)} recorded edits/options"+(f" · requested {target[0]} × {target[1]}" if isinstance(target,(list,tuple)) and len(target)==2 else ""))
                for kind,label,before,after,va in rows[:12]:lines.append(f"  {label}: {before} → {after} ({va})")
                if len(rows)>12:lines.append(tr("Additional edits available in recorded patch details."))
        except (OSError,ValueError,TypeError,KeyError):pass
        from .overlay_status import describe
        try:lines.extend(describe(c,s.get("overlay_preference","none")))
        except (OSError,ValueError,TypeError,KeyError):pass
    return list(dict.fromkeys(lines))[:256]

def inventory_details(folder):
    """Keep scan evidence separate from free-form progress and patch summaries."""
    from .session_log import read_json
    lines=[]
    info=read_json(Path(folder)/"executable-scope.json")
    if info:
        from .game_scope import summary
        lines.append(tr("Executable inventory"))
        lines.extend(summary(info))
        lines.extend(tr("Not found: ")+str(v) for v in info.get("missing_targets",[]))
        if info.get("warning"):lines.append(info["warning"])
    return list(dict.fromkeys(lines))[:256]

def event_text(row,*,has_local_inventory=False):
    event=row.get("event","")
    timestamp=str(row.get("utc",""))[:19].replace("T"," ")
    prefix=timestamp+" UTC  ·  " if timestamp else ""
    if event in ("workflow_summary","workflow_inventory"):
        details=[str(v) for v in row.get("details",[])]
        if event=="workflow_summary" and has_local_inventory:
            # Old saved summaries cannot recover redacted characters; the
            # separately displayed inventory comes from the actual scope file.
            details=[v for v in details if not ("[local path]" in v and ("possible launch targets:" in v or v.startswith(tr("Not found: "))))]
        return prefix+"\n"+"\n\n".join(details)
    if event=="session_saved":return ""
    if event=="baseline_assumed":return prefix+tr("Original game accepted for development; boot assumed, not verified. Continuing automatically.")
    if event=="operation_progress":return prefix+str(row.get("message",""))
    if event=="operation_started":return prefix+tr("Started: ")+str(row.get("operation","")).replace("_"," ")
    if event=="operation_finished":return prefix+str(row.get("operation","")).replace("_"," ")+" — "+str(row.get("result",""))+(" · "+str(row["error"]) if row.get("error") else "")
    if event=="test_observation":
        obs=row.get("observation") or {}
        return prefix+tr("Test result: ")+str(obs.get("outcome","unknown"))+" · "+str(row.get("key",""))
    if event=="memory_preparation":
        value=row.get("result") or {}
        return prefix+tr("Memory preparation: ")+str(value.get("note",""))
    if event=="checklist_updated":
        label=next((label for key,label,_ in CHECKS if key==row.get("check")),str(row.get("check","")))
        return prefix+tr("Checklist: ")+tr(label)+" — "+tr("checked" if row.get("checked") else "unchecked")
    if event=="baseline_overlay_finished":
        result=row.get("result") or {}
        return prefix+tr("Original overlay outcome: ")+str(result.get("outcome","unknown"))+" — "+str(result.get("note",""))
    if event=="candidate_rejected":return prefix+tr("Candidate rejected: ")+str(row.get("reason",""))
    if event=="native_continuation_observed":return prefix+tr("Original-mode diagnostic captured: ")+str((row.get("observation") or {}).get("kind",""))
    if event=="native_emulator_blocked":return prefix+tr("Automatic xemu diagnostic not started: ")+str(row.get("reason",""))
    if event=="native_emulator_result":
        result=row.get("result") or {}
        if result.get("status")=="probe_blocked":return prefix+tr("Diagnostic blocked before xemu launch: ")+str(result.get("candidate_kind","")).replace("_"," ")+" — "+str(result.get("reason",""))
        profile=result.get("firmware_profile") or {}
        name=("OXOS "+str(profile.get("version",""))) if isinstance(profile,dict) and profile.get("kind")=="oxos" else "custom firmware" if isinstance(profile,dict) and profile.get("kind")=="custom" else "firmware unspecified"
        visual=result.get("visual_evidence") or {}
        capture=visual.get("screen_capture_status")
        description={"all_near_black":"Captured display is near-black; gameplay not verified.","nonblack_surface_observed":"Non-black display captured; gameplay not verified.","not_captured":"Display capture unavailable; gameplay not verified.","unavailable":"Display evidence unavailable."}.get(capture,"")
        return prefix+tr("Automatic xemu diagnostic: ")+name+" · "+str(result.get("status","unknown"))+(" · "+str(result["reason"]) if result.get("reason") else " · "+tr("Emulator evidence only; physical Xbox not verified."))+("\n"+tr(description) if description else "")
    if event=="native_capture_unavailable":return prefix+tr("Diagnostic measurements unavailable: ")+str(row.get("reason",""))
    if event=="native_continuation_skipped":return prefix+tr("Remaining original-mode diagnostics skipped; existing verified measurements retained.")
    if event=="independent_overlay_ready":return prefix+tr("Separate overlay and INI prepared; hardware verification pending.")
    return prefix+event.replace("_"," ").capitalize()
