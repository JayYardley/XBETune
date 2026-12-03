"""Beginner patch selection. Never treats analysis findings as a written patch."""
from . import hd_catalog, test_lab

def known_match(xbe):
    return hd_catalog.identify(bytes(xbe.data),hd_catalog.load_catalog())

def recommended_key(match,external=False):
    if "1" in match.key and not external:return match.key
    options=match.game["options"]
    preferred="".join("1" if o.get("default",False) and not (external and o["id"]=="overlay") else "0" for o in options)
    # Do not automatically restore an already patched executable.
    if "1" in match.key:
        preferred="".join("0" if external and o["id"]=="overlay" else bit for o,bit in zip(options,match.key))
        return preferred if preferred in match.game["combos"] else match.key
    if preferred in match.game["combos"] and preferred!=match.key and "1" in preferred:return preferred
    return match.key

def available(xbe,res,*,target,ram,cable,mode="auto"):
    if res is None:return [],["Scan the game before generating an experimental patch."]
    ready=[];blocked=[]
    for candidate in test_lab.experiments(res,target=target,ram_mb=ram,cable=cable,active_mode=mode):
        if not candidate.ready:
            blocked.append(candidate.title+": "+"; ".join(candidate.evidence+candidate.warnings));continue
        errors,warnings=test_lab.preflight(xbe,res,candidate)
        if errors:
            blocked.append(candidate.title+": "+"; ".join(errors));continue
        ready.append((candidate,warnings))
    return ready,blocked
