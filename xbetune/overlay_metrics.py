"""Versioned, scoped display controls; no hardware measurement claims."""
KEYS=("show_fps","show_memory","show_frame_time","show_framebuffer","show_allocator_failures","show_debugger_status")
def parse_fields(section):
    result={}
    for key in KEYS:
        value=section.get(key)
        if value not in ("0","1"):raise ValueError("Missing or invalid overlay metric: "+key)
        result[key]=int(value)
    return result
def decode_mask(mask):
    if type(mask)!=int or not 0<=mask<=63:raise ValueError("Invalid overlay metric mask")
    return {key:bool(mask&(1<<i)) for i,key in enumerate(KEYS)}
def ini_fields(enabled=1,settings=None):
    if type(enabled)!=int or enabled not in (0,1):raise ValueError("Invalid overlay enabled value")
    values=dict.fromkeys(KEYS,1) if settings is None else settings
    if set(values)!=set(KEYS) or any(type(v)!=int or v not in (0,1) for v in values.values()):raise ValueError("Invalid metric settings")
    return "overlay_enabled="+str(enabled)+"\n"+"".join(k+"="+str(values[k])+"\n" for k in KEYS)
