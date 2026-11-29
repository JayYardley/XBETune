"""Conservative, plain-language explanations for XBETune's guided workflow.

A static finding is never evidence that a patched game runs on hardware.
This module deliberately has no Qt dependency so reports and the UI agree.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


STAGE_LABELS = {
    "discover": "Locating game code and executable sections",
    "findings": "Checking graphics functions and video settings",
    "sweep": "Disassembling and fingerprinting functions",
    "done": "Analysis complete",
    "symbols": "Recognizing Xbox graphics libraries",
    "textures": "Checking texture headers",
    "kb": "Comparing earlier discoveries",
}


@dataclass(frozen=True)
class GuidedResult:
    headline: str
    status: str
    explanation: str
    next_step: str
    warnings: tuple[str, ...]


def explain_analysis(verdict: dict, target_ram_mb: int = 64) -> GuidedResult:
    """Translate scanner verdicts without upgrading heuristic evidence to a promise."""
    level = verdict.get("level", "none")
    kind = verdict.get("kind", "game")
    if kind == "launcher":
        return GuidedResult(
            "This appears to be a game launcher", "review",
            "Its graphics may be handled by another executable in the game folder.",
            "Scan the game folder and open the executable that contains the renderer.", ())
    if kind == "no_d3d":
        return GuidedResult(
            "No Direct3D renderer identified", "review",
            "This file may not be responsible for video output, or its rendering path is not recognized.",
            "Inspect the other XBEs in the game folder or use Advanced Research.", ())
    if level == "good":
        head = "Possible video patch locations found"
        body = ("The analyzer linked graphics settings to code or data structures. "
                "This is structural evidence, not proof that 720p or another change will run correctly.")
        action = "Review the proposed changes and hardware memory budget before saving a test copy."
        status = "candidate"
    elif level == "weak":
        head = "Possible graphics settings need review"
        body = ("Some video-related values were found, but their purpose is not established well enough "
                "to recommend an automatic patch.")
        action = "Review findings in Advanced Research or compare a known-good reference patch."
        status = "review"
    else:
        head = "No sufficiently supported resolution patch found"
        body = "The scan did not link a safe resolution change to this executable. This is not proof that the game cannot be modified."
        action = "Try a deeper investigation or import an existing reference patch as evidence."
        status = "unavailable"
    warnings = ["A binary patch applying successfully does not mean the game boots or renders correctly."]
    if target_ram_mb == 64:
        warnings.append("Stock Xbox: 64 MB shared RAM. High-resolution framebuffers may exceed the game's memory budget.")
    else:
        warnings.append("128 MB support depends on hardware and firmware; detecting extra RAM alone does not prove a patch will work.")
    return GuidedResult(head, status, body, action, tuple(warnings))


def describe_finding(f) -> str:
    """A one-line summary while preserving the original evidence level."""
    cat = f.category if hasattr(f, "category") else f.get("category", "")
    title = f.title if hasattr(f, "title") else f.get("title", "Unknown")
    confidence = f.confidence if hasattr(f, "confidence") else f.get("confidence", "speculative")
    groups = {
        "resolution_setup": "Display resolution",
        "resolution_pair": "Possible width / height",
        "viewport_setup": "Viewport",
        "mode_dependent_resolution": "Video-mode switching",
        "resolution_table": "Resolution presets",
        "widescreen_path": "Widescreen handling",
        "projection_matrix": "Camera projection",
        "projection_call": "Camera projection",
        "fov_constant": "Field of view",
        "render_target": "Render target",
        "aspect_constant": "Aspect ratio",
        "d3d_symbol": "Xbox D3D library",
    }
    label = groups.get(cat, cat.replace("_", " ").capitalize() or "Graphics")
    # The label is *evidence strength*, not a runtime validation outcome.
    return f"{label}: {title}  ·  {confidence} evidence"


def useful_findings(findings: Iterable, limit: int = 12) -> list:
    """A short actionable list; don't swamp first-time users with library/texture noise."""
    allowed = {
        "resolution_setup", "viewport_setup", "resolution_pair", "resolution_table",
        "mode_dependent_resolution", "widescreen_path", "projection_matrix",
        "projection_call", "fov_constant", "render_target", "aspect_constant",
    }
    rank = {"confirmed": 0, "probable": 1, "speculative": 2}
    matches = [f for f in findings if (f.category if hasattr(f, "category") else f.get("category")) in allowed]
    matches.sort(key=lambda f: (rank.get(f.confidence if hasattr(f, "confidence") else f.get("confidence"), 3),
                                f.va if hasattr(f, "va") else f.get("va", 0)))
    return matches[:limit]


def patch_review_lines(recipes, target_ram_mb: int, source_path: str, destination_path: str) -> list[str]:
    """Content for a review dialog before any output file is written."""
    from os.path import abspath
    lines = [f"Proposed byte-level changes: {len(recipes)}", f"Source: {source_path}",
             f"Output: {destination_path}", f"Hardware target: {target_ram_mb} MB",
             "", "Changes:"]
    for r in recipes[:20]:
        lines.append(f"• {r.description} [evidence: {r.confidence}; VA 0x{r.va:X}] ")
    if len(recipes) > 20:
        lines.append(f"• ...and {len(recipes) - 20} more (see the plan table).")
    if abspath(source_path) == abspath(destination_path):
        lines.append("WARNING: The output path matches the source; this would replace the original file.")
    lines += ["", "A changed XBE has not been tested in-game. Keep the original and the rollback journal."]
    if target_ram_mb == 64:
        lines.append("64 MB warning: HD resolution or additional buffers can exceed available shared RAM.")
    return lines
