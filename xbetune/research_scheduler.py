"""Bounded local research preferences; eligibility is decided elsewhere.

Recompute from accepted native observations, never imported Companion
summaries or cached user-editable research scores. No new recipes, retry
budget, permission, quality tier or qualification is supplied here.
"""
from .native_research import plan

def signals(state):
    budget=(state.get("memory_preparation") or {}).get("nominal_color_depth_increase_bytes")
    research=plan(state,nominal_hd_bytes=budget)
    return frozenset(a["key"] for a in research["actions"])


def probe_order(state):
    """Only reorder the existing post-unified diagnostic fallback trio."""
    active=signals(state)
    order=["arena_highwater_observation","allocation_lifetime_observation","surface_graph_observation"]
    if "allocation_failure" in active:
        order=[order[1],order[0],order[2]]
    elif "surface_unknown" in active and "memory_pressure" not in active:
        order=[order[2],order[0],order[1]]
    return {kind:i for i,kind in enumerate(order)}


def memory_family_preferences(rows,state):
    """Constant bonus per family; never reorder two cuts of the same family.

    Only arena leads refer to a measured capacity route. Do not treat a
    generic allocation failure as proof a tagged pool is reducible, nor
    surface correlation as evidence a GPU ring can safely be reduced.
    """
    active=signals(state)
    groups={}
    for row in rows:
        family=row.get("family")
        if not isinstance(family,str) or not family:continue
        e=row.get("experiment")
        groups.setdefault(family,[]).append(frozenset(getattr(e,"touched",())))
    result={}
    for family,types in groups.items():
        if "arena" in active and all("arena_capacity" in t for t in types):
            result[family]=2
        elif "fmv_resource_chain" in active and all(t=={"fmv_native_format"} for t in types):
            result[family]=2
        elif "memory_pressure" in active and all(t and t<={
            "BackBufferCount","MultiSampleType"} for t in types):
            result[family]=1
    return result


def hd_hint(candidate,active):
    """Tie-break only among equally ranked eligible first-pass candidates."""
    if candidate.kind!="generated":return 0
    if candidate.stage=="research-runtime-targets" and "surface_graph" in active:return 1
    if candidate.stage.startswith("research-memory-recovery-") and "memory_pressure" in active:return 1
    return 0


def audit(state, selected, *, family_preferences=None, probe_preferences=None):
    return {"schema":"xbetune-local-research-scheduling-v1",
        "signals":sorted(signals(state)),
        "selected":selected,"family_preferences":dict(family_preferences or {}),
        "probe_preferences":dict(probe_preferences or {}),
        "eligibility_changed":False,"patch_qualification_authorized":False}
