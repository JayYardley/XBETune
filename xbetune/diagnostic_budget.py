"""Actual emitted payload accounting, not a section-placement authorization."""
CAPACITY=32*1024
HEARTBEAT_RESERVE=1024

def align(n):
    return (n+15)&~15

def estimate(code_bytes,data_bytes):
    if any(type(v)!=int or not 0<v<=CAPACITY for v in (code_bytes,data_bytes)):
        raise ValueError("Invalid diagnostic payload size")
    used=align(code_bytes)+align(data_bytes)
    modes={}
    for mode,overlay in (("none",0),("basic",8192),("advanced",16384)):
        total=used+overlay+HEARTBEAT_RESERVE
        modes[mode]={"budgeted_bytes":total,"remaining_bytes":CAPACITY-total,"fits_byte_budget":total<=CAPACITY}
    return {"capacity_bytes":CAPACITY,"code_bytes":code_bytes,"data_bytes":data_bytes,
            "aligned_payload_bytes":used,"fits_payload":used<=CAPACITY,
            "heartbeat_reserved_bytes":HEARTBEAT_RESERVE,"overlay_limits":modes,
            "section_placement_verified":False}
