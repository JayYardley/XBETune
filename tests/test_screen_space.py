import math
from types import SimpleNamespace as N
import pytest
from xbetune import screen_space as S
from xbetune import plan as P
from tests.test_widescreen import finding

def test_anamorphic_and_hd_have_same_full_display_aspect():
    for canvas in ((640,480),(720,480),(720,576),(1280,720)):
        assert S.viewport_aspect(canvas,(0,0,*canvas),16/9)==pytest.approx(16/9)
    assert S.viewport_aspect((720,480),(0,0,360,480),16/9)==pytest.approx(8/9)
    assert S.viewport_aspect((640,480),(32,16,576,448),16/9)==pytest.approx(12/7)
    with pytest.raises(ValueError): S.viewport_aspect((640,480),(32,0,640,480),16/9)

def test_horplus_respects_orientation_and_does_not_double_correct():
    h,v=S.horplus(math.pi/3,4/3,16/9,"vertical")
    assert v==pytest.approx(math.pi/3)
    old_h,_=S.fov_pair(v,4/3,"vertical")
    assert h>old_h
    assert S.horplus(old_h,4/3,16/9,"horizontal")==pytest.approx((h,v))
    with pytest.raises(ValueError): S.horplus(1,4/3,16/9,"unknown")

def test_reticle_and_hud_are_distinct_policies():
    assert S.map_screen((32,16,576,448),(0,0,1280,720),(320,240))==(640,360)
    for anchor in ((0,0),(.5,.5),(1,1)):
        orig=(640*anchor[0],480*anchor[1])
        dest=(1280*anchor[0],720*anchor[1])
        assert S.map_hud((640,480),(1280,720),4/3,16/9,orig,anchor)==pytest.approx(dest)
    assert S.map_hud((640,480),(1280,720),4/3,16/9,(100,100),(0,0))==pytest.approx((150,150))
    assert S.map_hud((640,480),(720,480),4/3,16/9,(100,100),(0,0))==pytest.approx((84.375,100))

def test_unknown_origin_not_guessed_and_mode_hypotheses_unverified():
    res=N(findings=[finding("resolution_setup","bb",{"linked":True,"width":720,"height":480}),
                    finding("viewport_setup","unknown",{"linked":True,"width":720,"height":480}),
                    finding("viewport_setup","known",{"linked":True,"width":360,"height":480,"origin":[360,0]})])
    rows=S.inspect(res)["hypotheses"]
    assert len(rows)==1 and rows[0]["identity"]=="known"
    assert not rows[0]["active_mode_verified"] and not rows[0]["patch_eligible"]
    assert rows[0]["display_hypotheses"][1]["viewport_aspect"]==pytest.approx(8/9)
    assert S.automatic_ratio_blocker(res.findings)

@pytest.mark.parametrize("category",["viewport_layout_table","screen_framing","computed_camera_ratio"])
def test_automatic_ratio_held_but_manual_research_remains(category):
    r=finding("projection_ratio_flow","ratio",{"const":{"va":0x22004,"bits":P.f2b(4/3)},
        "value":4/3,"representation":"aspect","candidate_eligible":True})
    res=N(findings=[r,finding(category,"lead",{})])
    rows=P.build_plan(res,P.PlanOptions(aspect_to=16/9,projection_evidence_only=True))
    assert not P.plan_recipes(rows)
    assert rows[0].note
    assert len(P.plan_recipes(P.build_plan(res,P.PlanOptions(aspect_to=16/9))))==1

def test_explicit_non_full_viewport_does_not_use_full_output_aspect():
    assert S.automatic_ratio_blocker([], (1280,720),(960,720))
    assert not S.automatic_ratio_blocker([], (1280,720),(1280,720))

def test_mixed_ui_coordinate_canvas_is_a_lead_not_patch():
    # Separate sprite and background rectangles, synthetic UI fixture.
    r=S.compare_ui_alignment((640,480),(1280,720),(80,370,40,40),(120,535,160,100))
    assert r["compatible_with_unscaled_position"]
    assert r["mapped_center"]==[200,585]
    assert r["canvas_scaled_sprite_size"]==[80,60]
    assert r["square_pixel_height_scaled_size"]==[60,60]
    assert not r["patch_eligible"] and not r["runtime_coordinate_source_verified"]
    assert not S.compare_ui_alignment((720,480),(1280,720),(80,370,40,40),(120,535,160,100))["compatible_with_unscaled_position"]
    assert not S.compare_ui_alignment((640,480),(1280,720),(180,565,40,40),(120,535,160,100))["compatible_with_unscaled_position"]

def test_mixed_ui_coordinate_rejects_invalid_bounds():
    with pytest.raises(ValueError):S.compare_ui_alignment((640,480),(1280,720),(1200,700,100,100),(120,535,160,100))
