from types import SimpleNamespace as S
from xbetune import viewport_ownership as V
from tests.test_surface_provenance import paired_fixture
from xbetune.symbols import SIGS

def test_positive_secondary_and_backbuffer_ownership():
    x,r,ins=paired_fixture()
    ops=[(m,o) for _,_,m,o in ins]
    # Acquire primary backbuffer, explicitly bind and construct full viewport.
    ops += [("push","0"),("push","0"),("push","0")] # replace with conventional returning getter
    ops=ops[:-3]+[("push","0"),("call","0x30800"),("push","0"),("push","eax"),("call","0x30400")]
    r.symbols[0x30800]=S(base="D3DDevice_GetBackBuffer2",ltcg=False,sig=SIGS["D3DDevice_GetBackBuffer2"])
    for i,v in enumerate((0,0,640,480,0,0x3f800000)):
        ops.append(("mov",f"dword ptr [{0x20040+i*4:#x}], {v:#x}"))
    ops.extend([("push","0x20040"),("call","0x30700")])
    ins=[(0x10000+i*5,5,m,o) for i,(m,o) in enumerate(ops)]
    r.funcs[0x10000]=S(size=len(ins)*5,calls=[(va,int(o,16)) for va,_,m,o in ins if m=="call"])
    r.disasm_function=lambda va:ins
    result=V.scan(x,r)
    assert not result["truncated"] and not result["runtime_verified"]
    assert [v["target_role"] for v in result["rows"]]==["surface","backbuffer"]
    assert tuple(result["rows"][1]["viewport"])==(0,0,640,480)
    r.branch_destinations.add(ins[-1][0])
    result=V.scan(x,r)
    assert len(result["rows"])==1 and result["unresolved_call_count"]==1
