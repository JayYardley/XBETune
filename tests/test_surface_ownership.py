from xbetune import surface_ownership as O,xemu_telemetry as T

def test_reused_address_is_not_safe_alias_or_live_bytes():
    log="""Target: [COLOR @ 0x00001000] (ln) aa:0 clip:x=0,w=640,y=0,h=480
Target: [COLOR @ 0x00001000] (ln) aa:0 clip:x=0,w=1280,y=0,h=720
Create: [COLOR @ 0x00001000 (640x480)] (ln) aa:0, clip:x=0,w=640,y=0,h=480,p=2560
[GPU->RAM] COLOR (ln) surface @ 0x00001000 (w=4,h=4,p=16,bpp=4)
[RAM->GPU] COLOR (ln) surface @ 0x00001000 (w=4,h=4,p=16,bpp=4)
[GPU->RAM] ZETA (ln) surface @ 0x00001020 (w=4,h=4,p=16,bpp=4)
[GPU->RAM] COLOR (sz) surface @ 0x00002000 (w=128,h=128,p=512,bpp=4)
"""
    got=T.interpret_trace(log)["surface_address_observations"]
    assert got["unique_addresses"]==3 and got["addresses_with_multiple_dimensions"]==1
    assert got["observed_linear_transfer_range_union_bytes"]==96
    assert got["distinct_linear_transfer_ranges"]==2
    assert got["live_peak_bytes"] is None and got["safe_memory_savings_bytes"] is None
    assert not got["allocation_ownership_verified"]

def test_invalid_or_unproven_transfer_geometry():
    log="""[GPU->RAM] COLOR (ln) surface @ 0x0ffffff0 (w=4,h=4,p=16,bpp=4)
[RAM->GPU] COLOR (ln) surface @ 0x00001000 (w=16,h=4,p=8,bpp=4)
Target: [COLOR @ 0xffffffff] (ln) aa:0 clip:x=0,w=640,y=0,h=480
"""
    got=O.summarize(log)
    assert got["observed_linear_transfer_range_union_bytes"] is None
    assert got["invalid_observations"]==2

def test_union_avoids_double_counting():
    assert O.union_size([(0,10),(5,15),(5,15),(20,30)])==25


def test_actual_xemu_trace_variants():
    trace="""nv2a_pgraph_surface_target       Target: [ZETA  @ 0x033d0000] (ln) aa:0 clip:x=0,w=1280,y=0,h=480
nv2a_pgraph_surface_create_zeta  Create: [ZETA  @ 0x033d0000 (1280x480)] (ln) aa:0, clip:x=0,w=1280,y=0,h=480,p=5120
nv2a_pgraph_surface_match_zeta   Match: [ZETA  @ 0x033d0000 (1280x480)] (ln) aa:0 clip:x=0,w=1280,y=0,h=480,p=5120
nv2a_pgraph_surface_upload [RAM->GPU] ZETA (lin) surface @ 0x033d0000 (w=1280,h=480,p=5120,bpp=4)
nv2a_pgraph_surface_invalidated 0x033d0000
"""
    got=O.summarize(trace)
    assert got["unique_addresses"]==1 and got["events"]=={"targets":1,"creates":1,"matches":1,"transfers":1}
    assert got["observed_linear_transfer_range_union_bytes"]==2457600
    assert got["address_groups"][0]["layouts"]==["ln"]
    assert got["address_groups"][0]["host_binding_invalidations"]==1
    assert got["live_peak_bytes"] is None
