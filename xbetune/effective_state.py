"""Explicit state coverage, not automatic injection authority."""
STATES=("target","depth","viewport","scissor","projection","vertex_shader","vertex_constants",
        "pixel_shader","pixel_constants","texture","sampler","render_state","vertex_stream","copy_state")

def coverage(touched,observations,generation):
    if type(generation)!=int or generation<0:raise ValueError("Invalid generation")
    touched=set(touched)
    if not touched<=set(STATES):raise ValueError("Unknown state")
    result={}
    for name in sorted(touched):
        o=observations.get(name);status="unknown"
        if isinstance(o,dict) and o.get("generation")==generation and o.get("complete") is True:
            if o.get("source") in ("verified_effective_write","verified_gpu_readback") and o.get("restorable") is True:
                status="verified_current"
            elif o.get("source")=="verified_reinitialize" and o.get("before_next_consumer") is True:
                status="reinitialized_before_use"
        result[name]=status
    return {"coverage":result,"contract_satisfied":all(v!="unknown" for v in result.values()),
            "runtime_verified":False,"injection_authorized":False}

def inventory(hazards):
    counts=hazards["counts"];reasons=[]
    if hazards["truncated"]:reasons.append("inventory_truncated")
    if counts["fast_shader_constants"] or counts["shader_mode"]:reasons.append("shader_cache_may_be_stale")
    if counts["recorded_commands"]:reasons.append("recorded_commands_may_bypass_tracking")
    if counts["fast_target"] or counts["target_binding"]:reasons.append("target_viewport_depth_dependency")
    return {"coverage":dict.fromkeys(STATES,"unknown"),"positive_hazards":reasons,
            "runtime_verified":False,"injection_authorized":False}
