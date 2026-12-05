import pytest
from xbetune import tile_budget as T
from xbetune.resource_observations import reuse_ownership

def test_modeled_720p_depth_capacity_and_aa():
    f=dict(width=1280,height=720,BackBufferCount=1,BackBufferFormat=0x12,
           MultiSampleType=0x11,EnableAutoDepthStencil=1,AutoDepthStencilFormat=0x2e)
    r=T.presentation_scenario(f)
    assert r["available"] and r["modeled_primary_bytes"]==7372800
    assert r["full_depth_tags_requested"]==57600
    assert r["remaining_tags_if_full_depth_only"]==19200
    assert not r["compression_saves_allocation_bytes"] and not r["hardware_fit_verified"]
    aa=T.presentation_scenario({**f,"MultiSampleType":0x1021})
    assert aa["full_depth_tags_exceed_assumed_capacity"]
    assert aa["modeled_primary_bytes"]==14745600
    assert not T.presentation_scenario({})["available"]
    assert not T.presentation_scenario({**f,"AutoDepthStencilFormat":0})["available"]

def test_pitch_alignment_and_budget():
    r=T.layout(960,540,4,depth=True)
    assert (r["pitch"],r["rows"],r["modeled_bytes"])==(4096,544,2228224)
    assert r["full_compression_tags"]==34816
    with pytest.raises(ValueError):T.layout(960,540,4,pitch=3072)
    with pytest.raises(ValueError):T.layout(1280,720,4,pitch=5000)

def test_region_and_tag_collisions_respect_lifetimes():
    a=T.Region("a",0,0,16384,512,0,2,0)
    b=T.Region("b",0,0,16384,512,1,3,0)
    r=T.validate_regions([a,a,b])
    assert r["peak_regions"]==2 and r["peak_tags"]==512
    assert set(r["issues"])=={"tile_slot_overlap:a:b","physical_overlap:a:b","compression_tag_overlap:a:b"}
    c=T.Region("b",0,0,16384,512,2,3,0)
    r=T.validate_regions([a,c])
    assert r["modeled_plan_consistent"] and not r["gpu_retirement_verified"]
    d=T.Region("overflow",1,16384,32768,512,0,2,T.TAG_CAPACITY-256)
    assert T.validate_regions([d])["issues"]==["compression_capacity:overflow"]
    with pytest.raises(ValueError):T.validate_regions([a,b,T.Region("bad",8,0,16384,512,0,1)])
    with pytest.raises(ValueError):T.validate_regions([a,T.Region("a",0,0,16384,512,0,3,0)])

def test_release_return_does_not_prove_retirement():
    r=reuse_ownership(3,3,2,0,0)
    assert r["release_returned_roles"]==["scene_texture","scene_surface_view"]
    assert not r["allocation_reclaimed_verified"] and not r["gpu_retirement_verified"]
    q=reuse_ownership(7,1,4,1,1)
    assert q["unreleased_reference_roles"]==["scene_surface_view","depth_surface"]
    assert q["quarantined"] and q["generation_status"]=="invalidated"
    with pytest.raises(ValueError):reuse_ownership(3,1,2,0,0)
