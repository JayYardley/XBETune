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
        leads=[r.text for r in refs if not r.text.casefold().endswith("/default.xbe") and r.text.casefold()!="default.xbe" and r.text.replace("\\","/").casefold()!="d:/default.xbe"]
        return {"schema":SCHEMA,"source_kind":"loose_xbe","members":[{"path":Path(xbe.path or "default.xbe").name,"sha256":xbe.sha256(),"valid":True,"references":[{"text":r.text,"confidence":r.confidence} for r in refs]}],
            "missing_targets":sorted(set(leads)),"multi_executable":bool(leads),"coverage_complete":False,
            "block_reason":"This executable references other XBEs. Select the complete original game folder or disc image so XBETune can identify every executable." if leads else ""}
    coverage=scan_game_folder(media)
    members=[]
    for e in coverage.executables:
        members.append({"path":e.path,"sha256":e.sha256,"valid":e.valid,
                        "references":[{"text":r.text,"target":r.target,"state":r.state,"confidence":r.confidence} for r in e.references]})
    multi=len(members)>1
    missing=coverage.missing_targets
    reason=""
    if multi:reason="This game contains multiple executables. The single-executable automatic planner cannot yet coordinate independent patches and test results for the entire game. Review whole-game coverage; no launcher-only result is treated as a whole-game patch."
    elif any(not e["valid"] for e in members):reason="An executable could not be inspected."
    elif any(r["confidence"]=="possible_argument_near_call_not_verified" and r["state"] in ("missing_or_external","ambiguous_multiple_matches") and re.match(r"(?i)^(d:[\\/]|/device/cdrom0/)",r["text"]) for e in members for r in e["references"]):
        reason="An executable has a possible code-linked disc launch target that is missing. Select complete media or review the whole-game inventory."
    return {"schema":SCHEMA,"source_kind":"complete_media","members":members,"missing_targets":missing,
            "multi_executable":multi,"coverage_complete":False,"block_reason":reason}

def summary(info):
    rows=[]
    for e in info["members"]:
        refs=e["references"]
        rows.append(e["path"]+(" — possible launch targets: "+", ".join(sorted({r["text"] for r in refs})) if refs else " — no literal XBE launch target found"))
    return rows[:256]
