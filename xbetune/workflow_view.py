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

def workflow_overview(session):
    """Return concise presentation state without changing workflow decisions.

    ``stage`` is 0 (choose), 1 (prepare), 2 (test), or 3 (results).
    ``tone`` is a stable style token; all other strings are translated here.
    This is not artifact validation, a test result, or connection evidence.
    In particular, saved files, transfers and checklist ticks never promote
    a candidate to a successful gameplay test.
    """
    def view(stage,status,next_step,detail,tone="neutral"):
        return {"stage":stage,"status":tr(status),"next_step":tr(next_step),
                "detail":tr(detail),"tone":tone}
    if not isinstance(session,dict) or not session:
        return view(0,"Choose a game",
            "Open your game folder, an XBE, or a disc image.",
            "XBETune checks the available game files and prepares separate test copies.")
    phase=session.get("phase")
    if phase not in ("baseline","prepare","test","complete","blocked","exhausted"):
        return view(1,"Session needs a review",
            "Review the saved session or start another game.",
            "The next step is not available from this session's current state.","warning")
    if session.get("hardware_confirmed") is not True:
        return view(1,"Confirm your test setup",
            "Check your Xbox and video settings before continuing.",
            "Choose I don't know for details you are unsure about; XBETune keeps unknown information separate.","active")
    if phase in ("complete","blocked","exhausted"):
        if phase=="complete":
            return view(3,"Results saved",
                "Review your results and keep the test copy you want to use.",
                "Results cover the checks you reported. Untested scenes, videos and transitions remain unverified.")
        return view(3,"More investigation needed" if phase=="blocked" else "Available tests finished",
            "Review the saved results and the available next steps below.",
            "An unfinished investigation is not a successful patch. Earlier observations remain useful.","warning")
    if phase=="baseline":
        return view(1,"Ready to analyse your game",
            "Choose your test options, then select Check my game.",
            "XBETune checks the original game and optional diagnostics, then memory and performance before higher-resolution tests.","active")
    current=session.get("current")
    current=current if isinstance(current,dict) else {}
    if phase=="test":
        if not current:
            return view(1,"Test preparation is incomplete",
                "Resume preparation before recording a result.",
                "There is no current test copy identified in this session.","warning")
        if current.get("media_pending"):
            return view(1,"Test preparation is incomplete",
                "Finish or retry preparation using the actions below.",
                "The patch may be saved, but the complete test files are not ready yet.","warning")
        key=str(current.get("key",""))
        qualification=session.get("qualification_return")
        qualification=qualification if isinstance(qualification,dict) else {}
        candidate=current.get("sha256")
        waiting=bool(qualification and candidate and (
            (candidate==qualification.get("sha256") and not session.get("overlay_parent")) or
            (key.startswith("overlay:") and session.get("qualification_ready")!=candidate)))
        if waiting:
            return view(1,"Diagnostic preparation is pending",
                "Continue diagnostic preparation or skip the optional overlay.",
                "The existing game files are retained while the separate diagnostic copy is prepared.","active")
        if key.startswith("memory-opt:"):
            return view(2,"Original-resolution memory test ready",
                "Try menus, gameplay, a video and a transition, then report what you checked.",
                "Memory and performance preparation comes before higher resolution. Savings and speed gains still need measurements.","active")
        if key.startswith(("storage:","overlay-storage:","overlay-hook:")):
            return view(2,"Compatibility test ready",
                "Check that the game starts and plays as before, then report the result.",
                "This test checks diagnostic storage or hooks. It does not establish an improvement in picture quality or speed.","active")
        if qualification.get("scope")=="original":
            return view(2,"Original-resolution diagnostic test ready",
                "Play the prepared copy and check the optional overlay if one was requested.",
                "Report only what you observe. Memory and performance checks come before higher-resolution tests.","active")
        return view(2,"Ready for your test",
            "Launch the prepared copy, try the checks below, then report what happened.",
            "Prepared or transferred files do not establish a successful gameplay test.","active")
    if session.get("diagnostic_route")=="hardware" and not session.get("hardware_diagnostic_reviewed"):
        return view(1,"Waiting for your Xbox observations",
            "Use the Xbox testing actions below, then select Report gameplay and continue.",
            "Report only what you tried. If testing is unfinished, save it for later without recording a result.","active")
    state=session.get("native_continuation")
    state=state if isinstance(state,dict) else {}
    if state.get("emulator_paused") is True and not state.get("skipped") and not state.get("completed"):
        return view(1,"Diagnostics paused",
            "Retry the remaining checks or continue with the results already collected.",
            "Untested areas remain unverified. Memory and performance checks still come before higher-resolution tests.","warning")
    memory=session.get("memory_preparation")
    memory=memory if isinstance(memory,dict) else {}
    # Do not display another executable's saved memory result as current.
    matching_memory=bool(session.get("source_sha256") and
        memory.get("source_sha256")==session.get("source_sha256"))
    if matching_memory and memory.get("status")=="awaiting_measurement":
        return view(1,"Memory checks need test observations",
            "Continue the memory comparison or choose to continue without heap changes.",
            "XBETune checks memory use at the original resolution before trying a supported reduction.","active")
    if matching_memory and memory.get("status")=="runtime_trial_ready":
        return view(1,"Preparing memory and performance tests",
            "Continue automatic preparation for the next original-resolution test.",
            "Supported changes are tried before higher resolution. A prepared trial is not proof of recovered memory.","active")
    if matching_memory and memory.get("status")=="analysis_incomplete":
        return view(1,"Memory analysis is incomplete",
            "Continue with the supported checks and review any unavailable results below.",
            "Unknown memory use stays unknown. XBETune does not treat missing readings as free memory.","warning")
    return view(1,"Preparing the next test",
        "Continue automatic preparation; XBETune will show when a test needs your input.",
        "Original-game diagnostics, memory and performance checks come before higher-resolution tests. Unsupported changes are left out.","active")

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
    # Resumed sessions may predate the activity events. Retain their saved
    # explanations here even when the main page uses concise instructions.
    # Never borrow an explicitly different source's notes. Old unscoped
    # notes stay readable, with the missing identity stated on every line.
    source=s.get("source_sha256")
    def saved_note(record,label,value):
        if not isinstance(record,dict) or not isinstance(value,str) or not value.strip():return
        recorded=record.get("source_sha256")
        if recorded and recorded!=source:return
        prefix="" if source and recorded==source else tr("Legacy note (source identity unavailable): ")
        lines.append(prefix+tr(label)+value.strip()[:1024])
    overlay=s.get("baseline_overlay_result")
    if isinstance(overlay,dict):
        for key,label in (("outcome","Original overlay result: "),
                          ("visibility","Reported original overlay visibility: "),
                          ("note","Original overlay note: ")):
            saved_note(overlay,label,overlay.get(key))
    memory=s.get("memory_preparation")
    if isinstance(memory,dict):
        for key,label in (("note","Memory preparation: "),
                          ("optimization_note","Original-resolution optimization: "),
                          ("optimization_blocker","Optimization limitation: ")):
            saved_note(memory,label,memory.get(key))
        performance=memory.get("performance_preparation")
        if isinstance(performance,dict):
            saved_note(memory,"Performance preparation: ",performance.get("note"))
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
