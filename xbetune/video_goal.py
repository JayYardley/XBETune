"""Xbox AV cable capabilities and requested patch outcomes.

A cable defines *permitted outputs*, NOT the branch of the game's old code that
should be edited. SD widescreen can be carried anamorphically by an interlaced
composite signal. Selecting component/720p must never filter away old 480p code.
"""
from __future__ import annotations

CABLES = (
    ("component", "Component / HD-capable AV"),
    ("composite", "Composite / SD (480i or PAL 576i)"),
    ("s_video", "S-Video / SD (480i or PAL 576i)"),
)
SD_WIDE = (720, 480)
HD_720 = (1280, 720)
HD_1080I = (1920, 1080)


def available_targets(cable: str, *, lab: bool = False) -> tuple[tuple[str, tuple[int, int]], ...]:
    """Targets for this hardware; these are *goals*, not observed game modes."""
    if cable not in dict(CABLES):
        raise ValueError(f"Unsupported AV connection: {cable}")
    sd = "Widescreen SD · 720 × 480 (anamorphic)"
    if cable != "component":
        return ((sd + " · interlaced output", SD_WIDE),)
    result = (("720p HD · 1280 × 720", HD_720),
              ("Widescreen SD · 720 × 480 (480i/480p output)", SD_WIDE))
    if not lab:
        result += (("1080i HD · experimental 1920 × 1080", HD_1080I),)
    return result


def validate_target(cable: str, target: tuple[int, int] | None) -> None:
    if cable not in dict(CABLES):
        raise ValueError(f"Unsupported AV connection: {cable}")
    if target is None:
        return
    if target not in [size for _, size in available_targets(cable)]:
        raise ValueError(f"{target[0]}×{target[1]} is not available over {cable}. "
                         "Composite and S-Video are SD interlaced; use component for HD output.")


def advice(cable: str, target: tuple[int, int] | None) -> str:
    validate_target(cable, target)
    if target is None:
        return "Choose a desired result. No existing game video branch is selected by this setting."
    if cable != "component":
        return ("SD interlaced output (480i NTSC / 576i PAL). Widescreen is an anamorphic/framing goal, "
                "not 480p or HD. Removing black bars may also need HUD or projection changes.")
    if target == HD_720:
        return ("Component can carry 720p when the console/region, dashboard setting and display support it. "
                "XBETune will examine existing SD/480p game code as well as 720p code to propose a test.")
    if target == HD_1080I:
        return ("1080i requires compatible hardware/dashboard/display; internal 1920×1080 rendering is "
                "experimental and especially memory-intensive.")
    return "Component can carry SD widescreen at 480i or 480p; the final signal depends on the console and game."


def find_target_index(combo, target: tuple[int, int] | None) -> int:
    """Qt QVariant cannot reliably compare Python tuples using QComboBox.findData.

    Compare the returned items as Python sequences instead; no Qt dependency in
    this function, so it remains cheap and independently testable.
    """
    for i in range(combo.count()):
        value = combo.itemData(i)
        if value is None and target is None:
            return i
        if isinstance(value, (tuple, list)) and isinstance(target, (tuple, list)) and tuple(value) == tuple(target):
            return i
    return -1
