"""Actual emitted payload accounting, not a section-placement authorization."""
CAPACITY=32*1024
HEARTBEAT_RESERVE=1024
PAGE=4096
# Conservative split for planned heartbeat code/state, not measured use.
HEARTBEAT_CODE=512
HEARTBEAT_DATA=512

def align(n):
    return (n+15)&~15

def page(n):return (n+PAGE-1)&~(PAGE-1)

def estimate(code_bytes,data_bytes):
    if any(type(v)!=int or not 0<v<=CAPACITY for v in (code_bytes,data_bytes)):
        raise ValueError("Invalid diagnostic payload size")
    used=align(code_bytes)+align(data_bytes)
    modes={}
    for mode,overlay in (("none",0),("basic",8192),("advanced",16384)):
        total=used+overlay+HEARTBEAT_RESERVE
        code=page(align(code_bytes)+overlay//2+HEARTBEAT_CODE)
        data=page(align(data_bytes)+overlay//2+HEARTBEAT_DATA)
        modes[mode]={"budgeted_bytes":total,"remaining_bytes":CAPACITY-total,"fits_byte_budget":total<=CAPACITY,
                     "page_aligned_code_bytes":code,"page_aligned_data_bytes":data,
                     "page_aligned_total_bytes":code+data,"fits_page_budget":code+data<=CAPACITY}
    return {"capacity_bytes":CAPACITY,"code_bytes":code_bytes,"data_bytes":data_bytes,
            "aligned_payload_bytes":used,"fits_payload":used<=CAPACITY,
            "heartbeat_reserved_bytes":HEARTBEAT_RESERVE,"overlay_limits":modes,
            "section_placement_verified":False}
