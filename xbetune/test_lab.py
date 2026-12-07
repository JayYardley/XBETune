"""Conservative, reversible 720p experiments built from actual analyzer findings.

This module does not claim native rendering. A JMP filename, an output mode and a
successful binary write are not measurements of the game's internal framebuffer.
Nothing is written until the user explicitly selects a variant and destination.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
from typing import Optional

from .xbe import Xbe
from .patch import PatchSession, PatchError
from .plan import PlanOptions, build_plan, plan_problems, plan_recipes, auto_source_mode
from .video_goal import validate_target

STAGES = (
    ("display", "1 · Display setup", "Change linked backbuffer and viewport dimensions only. This may still be stretched output."),
    ("surfaces", "2 · Internal rendering", "Also update discovered screen-sized render targets. Investigate texture, depth and memory limits."),
    ("projection", "3 · Perspective corrections", "Also adjust identified projection/aspect/FOV settings when supported."),
)
STAGE_KINDS = {
    "display": frozenset(("backbuffer", "viewport", "mode-table")),
    "surfaces": frozenset(("backbuffer", "viewport", "mode-table", "rt-full", "rt-frac")),
    "projection": frozenset(("backbuffer", "viewport", "mode-table", "rt-full", "rt-frac", "fov", "aspect", "fov-arg", "aspect-arg")),
}


@dataclass
class Experiment:
    key: str
    title: str
    description: str
    readiness: str                      # ready | missing_evidence | invalid
    evidence: tuple[str, ...]
    warnings: tuple[str, ...]
    recipes: tuple                      # Patch Recipe objects; never serialized as raw binaries in UI
    confidence: str
    touched: tuple[str, ...]
    target: tuple[int, int]
    estimated_color_savings_bytes: int | None = None
    estimated_depth_savings_bytes: int | None = None

    @property
    def ready(self) -> bool:
        return self.readiness == "ready"


def render_evidence(res) -> dict:
    """Separate *detected structures* from proof of native pixels or hardware success."""
    fs = getattr(res, "findings", ())
    has = lambda cat: [f for f in fs if f.category == cat]
    linked_bb = [f for f in has("resolution_setup") if f.data.get("linked")]
    evidence = {
        "linked_backbuffer": bool(linked_bb),
        "linked_viewport": any(f.data.get("linked") for f in has("viewport_setup")),
        "internal_render_targets": bool(has("render_target")),
        "projection_math": bool(has("projection_matrix") or has("projection_call") or has("fov_constant")),
        "known_widescreen_path": bool(has("widescreen_path")),
        "linked_ratio_flows":sum(bool(f.data.get("candidate_eligible")) for f in has("projection_ratio_flow")),
        "screen_framing_leads":len(has("screen_framing")),
        "native_render_measured": False,
        "working_on_hardware": False,
    }
    return evidence


def community_clues(definitions, xbe: Xbe) -> tuple[str, ...]:
    """Existing JMPs are research leads; CRC mismatches and upscale claims aren't fixes."""
    if not definitions:
        return ()
    import zlib
    from .patch_catalog import match_xbe
    identity = xbe.identity()
    found = match_xbe(definitions, identity["title_id"], zlib.crc32(bytes(xbe.data)) & 0xFFFFFFFF)
    clues = []
    for entry in found[:8]:
        match = entry.get("identity_match")
        exact = match == "title_id_and_crc32"
        assessment = entry.get("assessment", "other_patch_unverified")
        name = entry.get("name", "Community patch")
        msg = ("Exact XBE identity" if exact else "Title ID only; wrong revision possible")
        msg += f" · {name} · {entry.get('author', 'unknown')} · {assessment}"
        if assessment in ("display_table_only_candidate", "upscale_claim_or_warning"):
            msg += " · MAY ONLY SCALE THE IMAGE"
        clues.append(msg)
    return tuple(clues)


def experiments(res, *, target=(1280, 720), ram_mb=64, active_mode="auto", cable="component", include_low=False) -> list[Experiment]:
    """Produce *inspectable* cumulative stages with full patch dependency validation.

    Rules:
    * no linked D3D backbuffer => no automatic variants
    * no independent render targets => no stage-2 or stage-3 claim
    * missing projection evidence => stage-3 blocked
    * no speculative values unless the user deliberately opts in
    * linked display-mode groups remain intact; all recipes undergo preflight
    """
    validate_target(cable, target)
    if target not in ((1280, 720), (720, 480)):
        raise ValueError("Test Lab supports 1280x720 and 720x480; use Advanced for other modes")
    if ram_mb not in (64, 128):
        raise ValueError("Console RAM must be 64 or 128 MB")
    if active_mode not in ("auto", "480p", "720p", "sd_wide", "sd4x3", "pal", "1080i", "any"):
        raise ValueError("Unsupported existing-game code branch")
    opts = PlanOptions(backbuffer=target, viewport=target, internal=target,
                       scenario=active_mode, scale_render_targets=True,
                       include_speculative=include_low,
                       aspect_to=16 / 9, projection_evidence_only=True)
    rows = build_plan(res, opts)
    observations = render_evidence(res)
    results = []
    for stage, title, description in STAGES:
        # Build independent rows for each experiment; never carry checkbox state
        # forward or accidentally include an unrelated planner recipe.
        stage_rows = build_plan(res, opts)
        for row in stage_rows:
            row.include = bool(row.include and row.kind in STAGE_KINDS[stage]
                               and (include_low or row.confidence != "speculative"))
            if observations["known_widescreen_path"] and row.kind in ("aspect", "aspect-arg"):
                row.include = False
        warnings = []
        missing = []
        is_sd = target == (720, 480)
        if not observations["linked_backbuffer"] and not (is_sd and stage == "projection"):
            missing.append("No backbuffer setup linked to a graphics API call")
        if stage != "display" and not (is_sd and stage == "projection") and not any(
                r.include and r.kind in ("rt-full", "rt-frac") for r in stage_rows):
            missing.append("No independently identified screen-sized internal render targets")
        if stage == "projection" and not any(r.include and r.kind in ("fov", "aspect", "fov-arg", "aspect-arg") for r in stage_rows):
            missing.append("No decoded horizontal projection ratio correction candidates")
        if not observations["linked_viewport"]:
            warnings.append("No linked viewport control found; output may be scaled or misplaced")
        if observations["known_widescreen_path"]:
            warnings.append("Game already has widescreen logic; generic aspect edits are omitted")
        if observations["screen_framing_leads"]:
            warnings.append("Inset viewport detected: preserve its framing until camera, cinematic or effect intent is established.")
        if ram_mb == 64 and target == (1280, 720):
            warnings.append("Stock 64 MB Xbox: 720p may require reducing other memory allocations; high risk of black screen or crash")
        if active_mode == "any":
            warnings.append("All detected existing-game mode branches may be modified; use Advanced to narrow the source code")
        if active_mode == "auto":
            source = auto_source_mode(res.findings, target)
            if source and target == (1280, 720) and source != "720p":
                warnings.append(f"Existing 720p branch not identified; using possible {source} fallback code. Verify game execution path.")
            elif source is None:
                warnings.append("No labelled game mode branch identified; using unbranched graphics candidates only")
        if cable != "component":
            warnings.append("Composite/S-Video output is interlaced SD only; 720×480 describes image data, not 480p output")
        if stage == "display":
            warnings.append("Display setup only: even a successful boot is NOT evidence of native higher-resolution rendering")
        if stage != "display":
            warnings.append("Static discovery cannot prove main scene resolution or widescreen framing; inspect in-game results")
        errors = plan_problems(stage_rows)
        recipes = ()
        if not missing and not errors:
            try:
                recipes = tuple(plan_recipes(stage_rows))
            except (ValueError, KeyError, PatchError) as ex:
                errors.append(str(ex))
        if not recipes and not missing and not errors:
            missing.append("No matching, editable instruction/data sites")
        state = "invalid" if errors else ("missing_evidence" if missing else "ready")
        results.append(Experiment(stage, title, description, state,
                                  tuple(missing if missing else ("Backbuffer code was linked to D3D",)),
                                  tuple(warnings + errors), recipes if state == "ready" else (),
                                  "probable" if state == "ready" else "speculative",
                                  tuple(sorted({r.kind for r in stage_rows if r.include})), target))
    return results


def preflight(xbe: Xbe, res, experiment: Experiment) -> tuple[list[str], list[str]]:
    """Do not write on errors; return warnings separately for an explicit GUI preview."""
    if not experiment.ready or not experiment.recipes:
        return ["Experiment has no structurally valid patch plan"], []
    session = PatchSession(Xbe(bytes(xbe.data), xbe.path), res)
    problems = session.plan(list(experiment.recipes))
    warnings = list(experiment.warnings)
    for recipe in experiment.recipes:
        try:
            if session.state(recipe) == "already-applied":
                problems.append(f"{recipe.id}: bytes already contain the proposed change; nothing to test at this site")
        except PatchError as exc:
            problems.append(f"{recipe.id}: {exc}")
            continue
        for level, message in session.validate(recipe):
            # An automatic variant must not cut an instruction in half or
            # write into undecodable executable bytes. The manual planner is
            # still available for an experienced researcher.
            if level == "error" or any(x in message.lower() for x in
                                      ("instruction boundary", "outside any discovered function",
                                       "undecodable", "not within a decoded instruction")):
                problems.append(f"{recipe.id}: {message}")
            else:
                warnings.append(f"{recipe.id}: {message}")
    from .video_table import protected_edits
    problems.extend(protected_edits(res,experiment.recipes))
    from .allocation_layout import preflight as allocation_preflight
    problems.extend(allocation_preflight(xbe,res,experiment.recipes))
    from .surface_dependency_groups import preflight as paired_preflight
    problems.extend(paired_preflight(xbe,res,experiment.recipes))
    from .fmv_format_trial import preflight as fmv_preflight
    problems.extend(fmv_preflight(xbe,res,experiment))
    # Validate independent heap edits on the full plan before running the
    # existing strict native/composite reconstruction against its HD subset.
    from .runtime_refinement import split_heap
    from .pushbuffer_recovery import split as split_pushbuffer
    from .tagged_pool_recovery import split as split_pool
    try:graphics_experiment=split_heap(xbe,res,split_pushbuffer(xbe,res,split_pool(xbe,res,experiment)))
    except (PatchError,ValueError) as exc:
        problems.append(str(exc));graphics_experiment=experiment
    from .internal_composite_experiment import preflight as composite_preflight
    problems.extend(composite_preflight(xbe,res,graphics_experiment))
    from .sd_composite_experiment import preflight as sd_composite_preflight
    problems.extend(sd_composite_preflight(xbe,res,graphics_experiment))
    from .native_mode_candidate import preflight as native_preflight
    problems.extend(native_preflight(xbe,res,graphics_experiment))
    from .ltcg_display import preflight as ltcg_preflight
    problems.extend(ltcg_preflight(xbe,graphics_experiment))
    from .display_compatibility import assess
    for issue in assess(xbe,res,experiment):
        (problems if issue.level=="block" else warnings).append(issue.message)
    return problems, warnings


def save_experiment(xbe: Xbe, res, experiment: Experiment, output: str | Path,
                    *, ram_mb: int, active_mode: str, cable: str = "component") -> dict:
    """Create an exclusive new XBE, rollback journal and lab manifest, never in-place."""
    validate_target(cable, experiment.target)
    problems, warnings = preflight(xbe, res, experiment)
    if problems:
        raise PatchError("; ".join(problems))
    output = Path(output).expanduser().absolute()
    original = Path(xbe.path).expanduser().absolute() if xbe.path else None
    if output == original:
        raise PatchError("Original XBE is read-only; choose a different destination")
    if original and original.is_file() and sha256(original.read_bytes()).hexdigest() != sha256(bytes(xbe.data)).hexdigest():
        raise PatchError("The original XBE changed on disk after analysis; reopen and rescan before writing")
    if output.exists() or any(Path(str(output) + suffix).exists() for suffix in (".xbetune-patch.json", ".xbetune-lab.json")):
        raise PatchError("Output or a related journal already exists; no files overwritten")
    session = PatchSession(Xbe(bytes(xbe.data), xbe.path), res)
    session.apply(list(experiment.recipes), allow_warnings=True)
    from .runtime_graphics import digest_recipes
    session.apply(digest_recipes(xbe,session.xbe))
    journal = session.journal()
    from .reports import plan_hash
    manifest = {
        "plan_sha256":plan_hash(experiment.recipes),
        "schema": "xbetune-lab-v1", "created_utc": datetime.now(timezone.utc).isoformat(),
        "source_sha256": journal["source_sha256"], "patched_sha256": journal["patched_sha256"],
        "output_filename": output.name,
        "stage": experiment.key, "stage_title": experiment.title,
        "target_resolution": list(experiment.target),
        "ram_mb": ram_mb, "active_mode": active_mode, "av_cable": cable,
        "source_revision": "development-revision-"+str(__import__("xbetune.auto_pipeline",fromlist=["DEVELOPMENT_REVISION"]).DEVELOPMENT_REVISION),
        "patch_ids": [r.id for r in experiment.recipes],
        "title_id": str(xbe.identity().get("title_id","")),
        "patch_groups": [{"id":r.id,"group":r.group,"category":r.category,"fingerprint":r.fp} for r in experiment.recipes],
        "warnings": warnings, "evidence": list(experiment.evidence), "quality": "UNVERIFIED", "tests": [],
    }
    from .allocation_inventory import summary as allocation_summary
    manifest["allocation_inventory"] = allocation_summary(xbe,res)
    from .allocation_order import summary as order_summary
    manifest["allocation_order"]=order_summary(xbe,res)
    from .allocation_dependencies import summary as dependency_summary
    manifest["allocation_dependencies"]=dependency_summary(xbe,res)
    from .allocation_consumers import summary as consumer_summary
    manifest["allocation_consumers"]=consumer_summary(xbe,res)
    from .allocation_lifetime import summary as lifetime_summary
    manifest["allocation_lifetime"] = lifetime_summary(xbe,res)
    from .heap_inventory import summary as heap_summary
    manifest["heap_inventory"] = heap_summary(xbe,res)
    from .arena_capacity import summary as arena_summary
    manifest["arena_capacity"] = arena_summary(xbe,res)
    from .internal_resolution import summary as internal_summary
    if getattr(res,"xbe",None) is not None and res.xbe.sha256()==xbe.sha256():manifest["internal_resolution_inventory"]=internal_summary(xbe,res,ram_mb)
    from .surface_provenance import summary as provenance_summary
    if (getattr(res,"xbe",None) is not None and res.xbe.sha256()==xbe.sha256()
            and isinstance(getattr(res,"funcs",None),dict) and callable(getattr(res,"disasm_function",None))):
        manifest["surface_provenance"]=provenance_summary(xbe,res)
        from .static_surface_dependencies import summary as static_surface_summary
        manifest["static_surface_dependencies"]=static_surface_summary(xbe,res)
        from .viewport_ownership import scan as viewport_scan
        ownership=viewport_scan(xbe,res)
        manifest["viewport_ownership"]={"counts":{role:sum(v["target_role"]==role for v in ownership["rows"]) for role in ("surface","backbuffer")},
                                        "truncated":ownership["truncated"],"runtime_verified":False}
    from .scale_paths import summary as scaling_summary
    if (getattr(res,"xbe",None) is not None and res.xbe.sha256()==xbe.sha256()
            and isinstance(getattr(res,"funcs",None),dict) and callable(getattr(res,"disasm_function",None))):
        manifest["scaling_paths"]=scaling_summary(xbe,res)
    from .frame_analysis import summary as timing_summary
    timing=timing_summary(res)
    if timing is not None:manifest["timing_inventory"]=timing
    from .render_dependencies import inventory as rendering_dependencies
    manifest["render_dependencies"]=rendering_dependencies(res)
    from .graphics_contracts import inventory as graphics_inventory,strategy_policy
    manifest["graphics_contracts"]=graphics_inventory(res)
    manifest["quality_policy"]=strategy_policy()
    from .tile_budget import checked_changes as tile_changes
    manifest["tile_budget_scenarios"]=tile_changes(xbe,res,experiment.recipes)
    from .quality_selection import hypothesis
    manifest["rendering_hypothesis"]=hypothesis(experiment.key,experiment.recipes)
    manifest["native_raster_verified"]=False
    from .nv2a_dependencies import summary as gpu_summary
    manifest["nv2a_dependencies"]=gpu_summary(res)
    from .allocation_layout import gpu_links
    manifest["gpu_allocation_links"]=gpu_links(xbe,res)
    from .strategy_knowledge import Index
    strategy=Index(xbe,res).signature(experiment)
    if strategy is not None:manifest["strategy_signature"]=strategy
    if experiment.estimated_color_savings_bytes is not None:
        manifest["estimated_color_savings_bytes"] = experiment.estimated_color_savings_bytes
    if experiment.estimated_depth_savings_bytes is not None:
        manifest["estimated_depth_savings_bytes"] = experiment.estimated_depth_savings_bytes
    # Create the target exclusively. In case of any failed sidecar write, remove
    # only files created by this operation; never delete a preexisting file.
    made = []
    try:
        with output.open("xb") as stream:
            made.append(output)
            stream.write(session.xbe.data)
        for suffix, content in ((".xbetune-patch.json", journal), (".xbetune-lab.json", manifest)):
            path = Path(str(output) + suffix)
            with path.open("x", encoding="utf-8") as handle:
                made.append(path)
                json.dump(content, handle, indent=2)
    except Exception:
        for path in reversed(made):
            path.unlink(missing_ok=True)
        raise
    return {"output": str(output), "journal": str(output) + ".xbetune-patch.json",
            "manifest": str(output) + ".xbetune-lab.json", "recipes": len(experiment.recipes),
            "warnings": warnings, "sha256": journal["patched_sha256"]}


def record_test(manifest_path: str | Path, *, environment: str,
                boots: bool, displayed: bool, perspective_ok: bool, hud_ok: bool,
                internal_render_measured: bool = False, notes: str = "",
                internal_size: tuple[int, int] | None = None,
                measurement_method: str = "", fps: float | None = None,
                ram_free_mib: float | None = None, telemetry_source: str = "", diagnostic: dict | None = None) -> dict:
    """Append an explicitly self-reported observation. Never upgrade to 'verified native'."""
    if environment not in ("xemu", "original_xbox"):
        raise ValueError("Test environment must be xemu or original Xbox")
    path = Path(manifest_path)
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("schema") != "xbetune-lab-v1":
        raise ValueError("Not an XBETune Lab manifest")
    actual = path.with_name(manifest.get("output_filename", "")) if manifest.get("output_filename") else None
    if not actual or not actual.is_file():
        raise ValueError("Test XBE is missing; cannot attach an outcome to a file that was not tested")
    if sha256(actual.read_bytes()).hexdigest() != manifest["patched_sha256"]:
        raise ValueError("Test XBE has changed since the manifest was created; cannot attach an outcome")
    if internal_size is not None:
        if (not internal_render_measured or not isinstance(internal_size, (tuple, list)) or
            len(internal_size) != 2 or any(type(n) is not int or n <= 0 or n > 8192 for n in internal_size)):
            raise ValueError("Measured internal size must contain two positive pixel dimensions")
        if not measurement_method.strip():
            raise ValueError("Describe how the internal render-target dimensions were measured")
    import math
    for value,maximum,label in ((fps,1000,"FPS"),(ram_free_mib,256,"Free RAM")):
        if value is not None and (not math.isfinite(value) or not 0<=value<=maximum):
            raise ValueError(f"Invalid measured {label}")
    if (fps is not None or ram_free_mib is not None) and not telemetry_source.strip():
        raise ValueError("Specify the tool used to measure FPS or free RAM")
    target = manifest.get("target_resolution", [])
    if internal_size is None:
        rendering_evidence = "internal_render_size_not_recorded"
    elif list(internal_size) == target:
        rendering_evidence = "user_reported_internal_target_match"
    elif len(target) == 2 and internal_size[0] < target[0] and internal_size[1] < target[1]:
        rendering_evidence = "user_reported_subtarget_render_size"
    else:
        rendering_evidence = "user_reported_other_render_size"
    evidence = {
        "utc": datetime.now(timezone.utc).isoformat(), "environment": environment,
        "boots": bool(boots), "video_displayed": bool(displayed),
        "perspective_ok": bool(perspective_ok), "hud_ok": bool(hud_ok),
        "internal_render_measured": bool(internal_render_measured),
        "internal_render_size": list(internal_size) if internal_size else None,
        "measurement_method": measurement_method.strip()[:300] if internal_size else "",
        "rendering_evidence": rendering_evidence,
        "fps": fps, "ram_free_mib": ram_free_mib,
        "telemetry_source": telemetry_source.strip()[:300] if fps is not None or ram_free_mib is not None else "",
        "notes": str(notes)[:2000], "evidence_status": "user_reported_unverified",
    }
    if diagnostic:
        from .reports import enum, OUTCOMES, STAGES, TRI
        evidence.update(outcome=enum(diagnostic.get("outcome"),OUTCOMES),when=enum(diagnostic.get("when"),STAGES),baseline=enum(diagnostic.get("baseline"),TRI),audio=enum(diagnostic.get("audio"),TRI),signal=enum(diagnostic.get("signal"),TRI))
    manifest.setdefault("tests", []).append(evidence)
    # Atomic manifest replacement (preserves prior tests if interrupted).
    import tempfile
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(manifest, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return evidence


def memory_recovery_variants(xbe,res,*,target=(1280,720),ram_mb=64,cable="component",active_mode="auto"):
    """Add only known, linked and selected PP memory fields to a display plan."""
    from dataclasses import replace
    from .plan import MSAA_CODES
    base=experiments(res,target=target,ram_mb=ram_mb,cable=cable,active_mode=active_mode)[0]
    if not base.ready or preflight(xbe,res,base)[0]:return []
    linked={f.id for f in res.findings if f.category=="resolution_setup" and f.data.get("linked")}
    opts=PlanOptions(backbuffer=target,viewport=target,scenario=active_mode,buffers=1,msaa="none")
    rows=build_plan(res,opts)
    active={r.finding_id for r in rows if r.kind=="backbuffer" and r.include and r.finding_id in linked}
    additions={}
    for row in rows:
        if row.finding_id not in active or not row.include or row.confidence=="speculative":continue
        if row.kind=="buffers":
            try:
                if int(row.current)<=1:continue
            except ValueError:continue
        elif row.kind=="msaa":
            # Do not reinterpret undocumented sample codes.
            if row.current not in MSAA_CODES or row.current=="none":continue
        else:continue
        additions.setdefault(row.kind,[]).extend(row.recipes())
    variants=[]
    for kinds in (("buffers",),("msaa",),("buffers","msaa")):
        if not all(k in additions for k in kinds):continue
        extra=tuple(r for k in kinds for r in additions[k] if r.expected!=r.new)
        if not extra:continue
        c=replace(base,key="display-lean-"+"-".join(kinds),title="720p diagnostic · "+("one backbuffer" if kinds==("buffers",) else "no MSAA" if kinds==("msaa",) else "one backbuffer + no MSAA"),
                  description="Try lowering identified framebuffer memory requirements. This does not prove a memory shortage.",
                  recipes=base.recipes+extra,touched=tuple(sorted(set(base.touched)|set(kinds))))
        if not preflight(xbe,res,c)[0]:variants.append(c)
    return variants
