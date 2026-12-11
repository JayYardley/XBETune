"""Read-only game-wide Companion attachment matrix; NEVER patches a title.

Consumes Suite GameCoverage; filename strings and nearby calls are static
hints, not proven transitions. All XBEs need independent preflight.
"""
from __future__ import annotations
from collections import deque
from dataclasses import dataclass,asdict
from pathlib import PurePosixPath
from .game_coverage import GameCoverage

MAX_EXECUTABLES=256
MAX_REFERENCES=128*MAX_EXECUTABLES

@dataclass(frozen=True)
class ChainLink:
    source: str
    target: str | None
    reference: str
    resolution: str
    evidence: str
    runtime_confirmed: bool=False

@dataclass(frozen=True)
class Candidate:
    path: str
    sha256: str
    title_id: str | None
    parseable: bool
    role: str
    static_visibility: str
    readiness: str

@dataclass(frozen=True)
class AttachmentPlan:
    schema: str
    entry: str | None
    candidates: tuple[Candidate,...]
    links: tuple[ChainLink,...]
    unresolved: tuple[str,...]
    notes: tuple[str,...]
    automatic_attachment_authorized: bool=False
    live_hop_supported: bool=False
    def to_json(self):
        return asdict(self)

def _path(raw):
    if not isinstance(raw,str) or not raw or len(raw)>512:
        raise ValueError("Invalid executable path")
    norm=raw.replace("\\","/")
    parts=PurePosixPath(norm).parts
    if (norm.startswith("/") or ":" in norm or not parts or
        any(p in (".","..","") for p in parts) or
        not norm.casefold().endswith(".xbe")):
        raise ValueError("Unsafe executable path")
    return norm

def build(coverage: GameCoverage) -> AttachmentPlan:
    if (not isinstance(coverage,GameCoverage) or not coverage.executables or
        len(coverage.executables)>MAX_EXECUTABLES):
        raise ValueError("Invalid or oversized XBE inventory")
    indexed={}
    for exe in coverage.executables:
        path=_path(exe.path)
        if path.casefold() in indexed:
            raise ValueError("Case-insensitive executable collision")
        indexed[path.casefold()]=exe
    root=indexed.get("default.xbe")
    unresolved=[]
    if root is None or not root.valid:
        unresolved.append("Root default.xbe absent or not parseable; entry unknown.")
    links=[];count=0
    for exe in coverage.executables:
        source=_path(exe.path)
        for ref in exe.references:
            count+=1
            if count>MAX_REFERENCES:
                raise ValueError("Too many static path references")
            target=_path(ref.target) if ref.target else None
            if target is not None and target.casefold() not in indexed:
                raise ValueError("Target absent from inventory")
            if ref.state=="present" and target:
                resolution="exact_path_hint"
            elif ref.state=="present_by_filename" and target:
                resolution="unique_filename_guess"
            elif ref.state=="ambiguous_multiple_matches":
                resolution="ambiguous"
            else:
                resolution="unresolved"
            links.append(ChainLink(source,target,ref.text,resolution,ref.confidence))
            if resolution in ("ambiguous","unresolved"):
                unresolved.append(source+": unresolved possible XBE path ("+resolution+").")
    edges={key:[] for key in indexed}
    for edge in links:
        if edge.target and edge.resolution=="exact_path_hint":
            edges[edge.source.casefold()].append(edge.target.casefold())
    visited=set();todo=deque(["default.xbe"] if root and root.valid else [])
    while todo:
        key=todo.popleft()
        if key in visited:continue
        visited.add(key)
        todo.extend(x for x in edges[key] if x not in visited)
    candidates=[]
    for key,exe in sorted(indexed.items()):
        role="root_entry" if key=="default.xbe" else "secondary_or_nested"
        visibility=("root" if key=="default.xbe" else
                    "possibly_referenced" if key in visited else
                    "not_found_in_exact_static_path_hints")
        readiness=("individual_preflight_required" if exe.valid else "refuse_unparseable")
        candidates.append(Candidate(_path(exe.path),exe.sha256,exe.title_id,
                          bool(exe.valid),role,visibility,readiness))
    notes=(
        "All discovered XBEs are accounted for; no original is modified.",
        "Exact path hints are not proven launch calls; dynamic targets may be absent.",
        "Title switching replaces ordinary runtime state, hooks and sockets.",
        "Pre-qualify each executable independently; no live hook hopping.",
        "Preserve exact target names and directory layout in any approved deployment.",
        "Always require staging, source hashes, user consent, backups and rollback.",
        "An unsupported target must launch unmodified without Companion.",
    )
    return AttachmentPlan("xbetune-attachment-plan-v1",
         "default.xbe" if root else None,tuple(candidates),tuple(links),
         tuple(sorted(set(unresolved))),notes)
