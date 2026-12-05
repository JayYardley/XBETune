"""Interpret existing reviewed probe ownership counters conservatively.

The injected bit masks are ownership bookkeeping, not a complete resource
trace. A returned Release does not prove destruction or GPU retirement.
"""
ROLES={1:"scene_texture",2:"scene_surface_view",4:"depth_surface",8:"destination_texture"}

def reuse_ownership(owned,released,phase,fault,boundary):
    if any(type(n)!=int for n in (owned,released,phase,fault,boundary)):
        raise ValueError("Invalid ownership counter")
    if owned&~15 or released&~owned or phase not in range(5) or fault&~7 or boundary not in (0,1):
        raise ValueError("Invalid ownership mask")
    if phase==0 and (owned or released) or phase==1 and released or phase in (2,3) and owned!=released:
        raise ValueError("Inconsistent ownership phase")
    outstanding=owned&~released
    return {"schema":"xbetune-resource-ownership-v1",
            "acquired_reference_roles":[name for bit,name in ROLES.items() if owned&bit],
            "release_returned_roles":[name for bit,name in ROLES.items() if released&bit],
            "unreleased_reference_roles":[name for bit,name in ROLES.items() if outstanding&bit],
            "retained_or_uncertain":bool(outstanding) or phase==4,
            "quarantined":phase==4,"known_device_boundary":bool(boundary),
            "generation_status":"invalidated" if boundary else "unknown",
            "gpu_retirement_verified":False,"allocation_reclaimed_verified":False,
            "device_identity_verified":False,"whole_game_coverage":False}
