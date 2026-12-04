"""Shared labels and resource-budget explanations for optional test overlays."""
OPTIONS=(
    ("none","No testing overlay (No extra RAM cost)","No diagnostic code or state added by the overlay."),
    ("basic","Basic testing overlay (Tiny RAM cost)","FPS and current free MiB; up to 8 KiB code and persistent state, excluding stack, page and renderer costs."),
    ("advanced","Advanced testing overlay (Bigger RAM cost)","FPS, free/total/minimum RAM, frame interval and 24-sample history, framebuffer estimate and selected allocator failures where supported. CPU usage unavailable until measured. Up to 16 KiB code and persistent state, excluding stack, page and renderer costs."),
)
