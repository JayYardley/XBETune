"""Shared labels and resource-budget explanations for optional test overlays."""
OPTIONS=(
    ("none","None","Clean test unless live control while hidden is selected."),
    ("basic","Basic","FPS and current free MiB. Live-switchable variants reserve Advanced-capacity storage."),
    ("advanced","Advanced","FPS, free/total/minimum RAM, frame interval and 24-sample history, framebuffer estimate and selected allocator failures where supported. CPU usage unavailable until measured. Up to 16 KiB code and persistent state, excluding stack, page and renderer costs."),
)
