"""Mandatory automatic-session executable scope.
A filename lead is not a proven runtime launch. The single-XBE planner
cannot honestly claim full coverage of a multi-executable title.
"""
from pathlib import Path
from .game_coverage import executable_references,scan_game_folder
import re

SCHEMA="xbetune-game-scope-v1"

def scope(xbe,media):
    if media is None:
        refs=executable_references(xbe)
        filename=Path(xbe.path or "default.xbe").name.casefold()
        leads=[r.text for r in refs if r.text.replace("\\","/").casefold() not in (filename,"d:/"+filename)]
        return {"schema":SCHEMA,"source_kind":"loose_xbe","members":[{"path":Path(xbe.path or "default.xbe").name,"sha256":xbe.sha256(),"valid":True,"references":[{"text":r.text,"confidence":r.confidence,"possible_callsite_va":r.possible_callsite_va} for r in refs]}],
            "missing_targets":sorted(set(leads)),"multi_executable":False,"coverage_complete":False,
            "block_reason":"","warning":"Other executables referenced but not supplied. Continuing with this file; open the complete game for wider coverage." if leads else ""}
    coverage=scan_game_folder(media)
    members=[]
    for e in coverage.executables:
        members.append({"path":e.path,"sha256":e.sha256,"valid":e.valid,
                        "references":[{"text":r.text,"target":r.target,"state":r.state,"confidence":r.confidence,"possible_callsite_va":r.possible_callsite_va} for r in e.references]})
    multi=len(members)>1
    missing=coverage.missing_targets
    return {"schema":SCHEMA,"source_kind":"complete_media","members":members,"missing_targets":missing,
            "multi_executable":multi,"coverage_complete":False,"block_reason":"","warning":"Some referenced executables were not found. Optional or debug files may be absent. Continuing with available files." if missing else ""}

def summary(info):
    rows=[]
    for e in info["members"]:
        refs=e["references"]
        rows.append(e["path"]+(" — possible launch targets: "+", ".join(sorted({r["text"] for r in refs})) if refs else " — no literal XBE launch target found"))
    return rows[:256]
