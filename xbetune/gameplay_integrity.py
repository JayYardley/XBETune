"""Visible regression classification; never infer root cause from symptoms."""
SYMPTOMS={
    "effect_region":("distorted","Effects or image stuck in a corner / partial screen",
        "Compare render-target dimensions, viewport, scissor, pitch, UV sampling and full-screen composite against the original. Preserve intentional smaller effects surfaces."),
    "animation":("distorted","Missing or incorrect character animation",
        "Compare animation, streaming and simulation timing with stock. Inspect changed data consumers and allocation failures; memory exhaustion is not established."),
    "input":("distorted","Controls unresponsive or behaving incorrectly",
        "Compare controller polling, simulation timestep and CPU timing independently of graphics changes. Do not assume a clock or memory cause."),
    "fmv_picture":("fmv","Video cropped, corrupted, black or stretched",
        "Trace decoder output dimensions, stride, upload surface and presentation rectangle separately. Preserve codec arithmetic and source media dimensions."),
    "fmv_timing":("fmv","Video or audio speed / synchronization incorrect",
        "Check clock assumptions, decoder timing and audio synchronization separately from display mode."),
    "transition":("freeze","Freeze during level load or return from video",
        "Compare pre/post transition allocation lifetimes, free pages, contiguous request constraints, resource release and streaming. A freeze alone does not establish out-of-memory."),
    "hud_projection":("hud","HUD, aiming or camera alignment incorrect",
        "Trace projection, aspect ratio, screen-space UI and viewport consumers; do not scale world or UI constants indiscriminately."),
}
def clean(value,outcome=None):
    if not isinstance(value,str) or value not in SYMPTOMS:return None
    if outcome is not None and SYMPTOMS[value][0]!=outcome:return None
    return value

def advice(value):
    return SYMPTOMS[value][2] if clean(value) else None

# Only scoped evidence. A visual pass is never a complete HD verification.
CHECKS=("boot_menu","gameplay_controls_animation","effects_and_composite","hud_camera",
        "fmv_and_audio","level_transition","post_fmv_recovery","native_resolution","memory_budget")
def coverage(observations):
    if not isinstance(observations,dict):observations={}
    values={k:(observations.get(k) if observations.get(k) in ("pass","fail","unknown") else "unknown") for k in CHECKS}
    return {"checks":values,"failed":[k for k in CHECKS if values[k]=="fail"],
            "unverified":[k for k in CHECKS if values[k]=="unknown"],
            "all_checks_reported_pass":all(v=="pass" for v in values.values()),
            "automatic_promotion_allowed":False}
