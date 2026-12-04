from types import SimpleNamespace as S
from xbetune import surface_provenance as P
from xbetune.symbols import SIGS
from tests.test_surface_provenance import fixture

def viewport_fixture(width=1280,height=720):
    x,r,old=fixture()
    target=0x30500
    r.symbols[target]=S(base="D3DDevice_SetViewport",ltcg=False,sig=SIGS["D3DDevice_SetViewport"])
    before=next(i+1 for i,(_,_,m,o) in enumerate(old) if m=="call" and int(o,16)==0x30400)
    # Two image-surface origins; only argument position suggests a depth role.
    ops=[(m,o) for _,_,m,o in old[:5]]
    ops += [("push",v) for v in ("0x20008","0x6","0x2d0","0x500")]+[("call","0x30000")]
    ops += [(m,o) for _,_,m,o in old[5:before-3]]
    ops += [("push","dword ptr [0x20008]"),("push","dword ptr [0x20000]"),("call","0x30400")]
    for i,v in enumerate((0,0,width,height,0,0x3f800000)):
        ops.append(("mov",f"dword ptr [{0x20100+i*4:#x}], {v:#x}"))
    ops += [("push","0x20100"),("call",hex(target))]
    ops += [(m,o) for _,_,m,o in old[before:]]
    ins=[(0x10000+i*5,5,m,o) for i,(m,o) in enumerate(ops)]
    r.funcs[0x10000]=S(size=len(ins)*5,calls=[(a,int(o,16)) for a,_,m,o in ins if m=="call"])
    r.disasm_function=lambda a:ins
    return x,r,ins

def test_dimension_dependencies():
    x,r,ins=viewport_fixture()
    v=P.scan(x,r);c=v["dependency_counts"]
    assert c["paired_surface_arguments"]==c["paired_dimensions_match"]==1
    assert c["viewport_dimensions_match"]==c["whole_surface_copy"]==1
    assert P.clean(v)==P.summary(x,r)
    x,r,ins=viewport_fixture(1400,720)
    assert P.scan(x,r)["dependency_counts"]["viewport_exceeds_surface"]==1
    x,r,ins=viewport_fixture(960,540)
    assert P.scan(x,r)["dependency_counts"]["viewport_other_dimensions"]==1

def test_viewport_requires_fresh_complete_structure():
    x,r,ins=viewport_fixture()
    i=next(i for i,(_,_,m,o) in enumerate(ins) if m=="mov" and "0x20108" in o)
    a,n,m,o=ins[i];ins[i]=(a,n,"nop","")
    assert P.scan(x,r)["dependency_counts"]["viewport_dimensions_match"]==0
    x,r,ins=viewport_fixture()
    r.branch_destinations.add(next(a for a,_,m,o in ins if m=="mov"))
    assert P.scan(x,r)["dependency_counts"]["viewport_dimensions_match"]==0
