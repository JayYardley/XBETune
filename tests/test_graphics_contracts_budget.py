from types import SimpleNamespace as NS
import pytest
from xbetune import graphics_contracts as C,surface_budget as B

def test_quality_policy_is_not_runtime_claim():
    p=C.strategy_policy()
    assert p["priority"]==["native_720p","adaptive","hybrid","scaled"]
    assert p["scaled_opt_in"] and not p["existing_hd_required"]
    assert not p["native_raster_verified"] and p["classification"]=="unverified"

def test_named_leads_deduplicate_and_never_authorize():
    f=NS(category="d3d_callsite",va=0x10000,data={"callee":"D3DDevice_SetVertexShaderConstantFast"})
    r=NS(findings=[f,f],funcs={1:NS(calls=[(0x10000,2),(0x10005,3),(0x10010,4)])},
         symbols={2:NS(base="D3DDevice_SetVertexShaderConstantFast"),3:NS(base="D3DDevice_RunPushBuffer"),4:NS(base="D3DDevice_SetCopyRectsState")})
    o=C.inventory(r)
    assert o["named_sites"]==3
    assert o["counts"]["fast_shader_constants"]==1
    assert o["counts"]["recorded_commands"]==1
    assert not o["effective_state_verified"] and not o["resource_lifetime_verified"] and not o["injection_authorized"]
    assert {k for k,_ in C.warnings(o)}=={"effective_gpu_state","copy_contract"}
    assert C.inventory(NS())["named_sites"]==0

def test_surface_pitch_and_samples():
    assert B.surface_bytes(640,480,4)==1228800
    assert B.surface_bytes(960,540,4,pitch=4096,height_alignment=16,allocation_alignment=16384)==4096*544
    assert B.surface_bytes(1280,720,4,sample_x=2,sample_y=2)==14745600
    with pytest.raises(ValueError):B.surface_bytes(960,540,4,pitch=3800)
    with pytest.raises(ValueError):B.surface_bytes(1,1,4,row_alignment=0)

def test_peak_unique_allocations_overlap_and_unknown():
    a=B.Allocation("old",100,0,2)
    r=B.peak([a,a,B.Allocation("new",200,1,3),B.Allocation("unknown",None,2,3)])
    assert r=={"known_peak_bytes":300,"unknown_peak_allocations":1,
               "complete_for_listed_allocations":False,"hardware_fit_verified":False}
    assert B.peak([a,B.Allocation("new",200,2,3)])["known_peak_bytes"]==200
    with pytest.raises(ValueError):B.peak([a,B.Allocation("old",101,0,2)])

def test_presentation_no_false_fit_claim():
    f=dict(width=1280,height=720,BackBufferCount=1,BackBufferFormat=0x12,MultiSampleType=0x11,EnableAutoDepthStencil=1,AutoDepthStencilFormat=0x2e)
    r=B.presentation(f)
    assert r["known_backbuffer_depth_bytes"]==1280*720*8
    assert r["depth_known"] and not r["complete"] and not r["hardware_fit_verified"]
    del f["AutoDepthStencilFormat"]
    r=B.presentation(f)
    assert r["known_backbuffer_depth_bytes"]==1280*720*4 and r["depth_bytes"] is None and not r["depth_known"]
    assert B.presentation({})["known_backbuffer_depth_bytes"] is None
