"""Read-only whole-game baseline/candidate observations, never a pass oracle."""
from pathlib import Path
from . import xemu_runner as R
from .game_coverage import inventory_game

def member_index(coverage):
    result={}
    for entry in coverage.executables:
        key=entry.path.casefold()
        if key in result:raise R.RunnerError("Ambiguous executable path in disc inventory")
        result[key]={"path":entry.path,"sha256":entry.sha256,"valid":entry.valid}
    if "default.xbe" not in result or not result["default.xbe"]["valid"]:
        raise R.RunnerError("Complete disc needs a valid root default.xbe")
    return result

def summarize(original,patched,baseline,candidate):
    rows=[]
    def observed(report):
        return {x["path"].casefold() for x in report.get("guest_images",[]) if x.get("device")=="disc" and isinstance(x.get("path"),str)}
    first=observed(baseline);second=observed(candidate)
    for path in sorted(set(original)|set(patched)):
        a,b=original.get(path),patched.get(path)
        rows.append({"path":(a or b)["path"],"source_sha256":a["sha256"] if a else None,
                     "candidate_sha256":b["sha256"] if b else None,
                     "state":"added" if a is None else "removed" if b is None else "changed" if a["sha256"]!=b["sha256"] else "unchanged",
                     "baseline_loaded_name_observed":path in first,"candidate_loaded_name_observed":path in second,
                     "compatibility":"unverified"})
    changed=[r for r in rows if r["state"]!="unchanged"]
    return {"members":rows,"changed_count":len(changed),
            "changed_member_names_observed":sum(r["candidate_loaded_name_observed"] for r in changed if r["state"]!="removed"),
            "baseline_only_sampled_names":sorted(first-second),"candidate_only_sampled_names":sorted(second-first),
            "unmatched_baseline_names":sorted(first-set(original)),"unmatched_candidate_names":sorted(second-set(patched)),
            "quality":"UNVERIFIED","automatic_promotion_allowed":False,
            "note":"Loaded-image names and render-surface samples are evidence only; missing samples are not proof of failure. No gameplay or native-resolution equivalence is inferred."}

def run(*,baseline,candidate,xdvdfs,xemu,mcpx,bios,hdd,seconds=45,display="xvfb",ram_mb=64,eeprom=None,screenshots=None):
    original=R._input(baseline,"baseline disc")
    patched=R._input(candidate,"candidate disc")
    disk=R._input(hdd,"HDD")
    if any(p.suffix.lower() not in (".iso",".xiso") for p in (original,patched)):
        raise R.RunnerError("Comparison requires complete ISO/XISO images")
    digest_a,digest_b,digest_hdd=R._sha(original),R._sha(patched),R._sha(disk)
    a=member_index(inventory_game(original,xdvdfs=xdvdfs))
    b=member_index(inventory_game(patched,xdvdfs=xdvdfs))
    shots=Path(screenshots).expanduser().absolute() if screenshots else None
    if shots is not None:
        if display!="xvfb" or not shots.is_dir() or any((shots/name).exists() for name in ("baseline.png","candidate.png")):
            raise R.RunnerError("Select an existing private screenshot directory without previous baseline/candidate PNGs")
    common=dict(xemu=xemu,mcpx=mcpx,bios=bios,hdd=disk,seconds=seconds,display=display,ram_mb=ram_mb,eeprom=eeprom)
    first=R.run(**common,iso=original,screenshot=shots/"baseline.png" if shots else None)
    if first.get("disc_sha256")!=digest_a or R._sha(original)!=digest_a or R._sha(disk)!=digest_hdd:
        raise R.RunnerError("Baseline media or backing HDD changed during comparison")
    second=R.run(**common,iso=patched,screenshot=shots/"candidate.png" if shots else None)
    if second.get("disc_sha256")!=digest_b or R._sha(patched)!=digest_b or R._sha(original)!=digest_a or R._sha(disk)!=digest_hdd:
        raise R.RunnerError("Comparison media or backing HDD changed")
    return {"schema":"xbetune-xemu-comparison-v1","baseline_sha256":digest_a,"candidate_sha256":digest_b,
            "disc_bytes_identical":digest_a==digest_b,"hdd_backing_unchanged":True,
            "ram_mb":ram_mb,"baseline":first,"candidate":second,**summarize(a,b,first,second)}
