import math,struct
from types import SimpleNamespace as N
from xbetune import widescreen as W,plan as P

def finding(cat,id,data,va=0x11000,fn=0x11000):
    return N(category=cat,id=id,data=data,va=va,func_va=fn,confidence="probable",fp_exact=None,title=cat)

def fixture(inverse=False,shared=False,branch=False):
    ratio=0x22004;scale=0x22000
    x=N(section_of_va=lambda va:N(executable=False,flags=0),read_va=lambda va,n:struct.pack("<f",1.25 if va==scale else .75 if inverse else 4/3))
    ins=[(0x11000,6,"fld","dword ptr [0x22000]"),(0x11006,3,"fstp","dword ptr [edi + 0x14]"),
         (0x11009,6,"fld","dword ptr [0x22000]"),(0x1100f,6,"fmul" if inverse else "fdiv","dword ptr [0x22004]"),
         (0x11015,2,"fstp","dword ptr [edi]"),(0x11017,1,"ret","")]
    res=N(xbe=x,findings=[finding("projection_matrix","m",{"linked":"SetTransform","struct":{"base":"edi","disp":0}}),
                         finding("projection_setup","s",{"linked":True,"matrix":"m"})],
          xrefs={ratio:[0x1100f]+([0x12000] if shared else [])},branch_destinations={0x11009} if branch else set(),
          disasm_function=lambda va:ins)
    return res

def test_ratio_dataflow_requires_linked_matrix_and_exclusive_use():
    for inverse in (False,True):
        res=fixture(inverse)
        h=W.inspect(res)["ratio_flows"][0]
        assert h["candidate_eligible"] and h["vertical_scale_preserved"]
        assert h["representation"]==("inverse_aspect" if inverse else "aspect")
        res.findings.append(finding("projection_ratio_flow","r",{"const":{"va":h["ratio_va"],"bits":h["ratio_bits"]},"value":h["value"],"representation":h["representation"],"candidate_eligible":True}))
        res.findings.append(finding("aspect_constant","raw",{"const":{"va":0x22008,"bits":P.f2b(4/3)},"value":4/3}))
        res.findings.append(finding("fov_constant","rawf",{"const":{"va":0x2200c,"bits":P.f2b(1.0)},"value":1.0}))
        rows=P.build_plan(res,P.PlanOptions(aspect_to=16/9,fov_horplus=(4/3,16/9),projection_evidence_only=True))
        edits=P.plan_recipes(rows)
        assert len(edits)==1 and edits[0].va==0x22004
        assert abs(struct.unpack("<f",edits[0].new)[0]-(9/16 if inverse else 16/9))<1e-6
        res.findings.append(finding("widescreen_path","native",{}))
        assert not P.plan_recipes(P.build_plan(res,P.PlanOptions(aspect_to=16/9,projection_evidence_only=True)))
    assert not W.inspect(fixture(shared=True))["ratio_flows"][0]["candidate_eligible"]
    assert not W.inspect(fixture(branch=True))["ratio_flows"]
    res=fixture();res.findings.pop()
    assert not W.inspect(res)["ratio_flows"]

def test_framing_lead_preserves_inset_and_does_not_remove_bars():
    res=N(findings=[finding("resolution_setup","bb",{"linked":"CreateDevice","width":1280,"height":720}),
                    finding("viewport_setup","vp",{"linked":"SetViewport","width":960,"height":720,"origin":[160,0]})])
    row=W.framing(res)[0]
    assert row["centered"]==[{"canvas":[1280,720],"kind":"pillarbox_lead"}]
    assert not row["removal_eligible"]
    assert W.horizontal_fov(math.pi/3,16/9)>W.horizontal_fov(math.pi/3,4/3)
