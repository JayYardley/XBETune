from types import SimpleNamespace as S
from xbetune import surface_provenance as P
from tests.test_surface_provenance import fixture

def separated():
    x,r,ins=fixture()
    # Divide the original straight-line sequence into creation, binding/copy
    # and present helpers, each with a known plain return.
    ends=[i+1 for i,(_,_,m,_) in enumerate(ins) if m=="call"]
    groups=[ins[:ends[1]],ins[ends[1]:ends[3]],ins[ends[3]:]]
    helpers={};r.funcs={}
    for i,group in enumerate(groups):
        base=0x40000+i*0x1000
        code=[(base+j*5,5,m,o) for j,(_,_,m,o) in enumerate(group)]
        code.append((base+len(code)*5,1,"ret",""))
        helpers[base]=code
        r.funcs[base]=S(size=len(group)*5+1,calls=[(a,int(o,16)) for a,_,m,o in code if m=="call"])
    root=0x10000;code=[(root+i*5,5,"call",hex(va)) for i,va in enumerate(helpers)]
    code.append((root+len(helpers)*5,1,"ret",""))
    r.funcs[root]=S(size=len(helpers)*5+1,calls=[(a,int(o,16)) for a,_,m,o in code if m=="call"])
    helpers[root]=code;r.disasm_function=lambda va:helpers[va]
    return x,r,helpers

def test_cross_function_chain():
    x,r,code=separated()
    v=P.scan(x,r)
    assert v["cross_function"]["counts"]==dict.fromkeys(P.CROSS_KEYS,1)
    assert P.clean(v)==P.summary(x,r)
    assert v["cross_function"]["edges"][-1]["root_function_va"]==0x10000
    assert [row["function_va"] for row in v["cross_function"]["edges"]]==[0x41000,0x41000,0x42000]

def test_unknown_helper_refuses_chain():
    x,r,code=separated()
    code[0x41000][-1]=(code[0x41000][-1][0],1,"ret","4")
    assert P.scan(x,r)["cross_function"]["counts"]["copy_then_present"]==0
    x,r,code=separated()
    r.branch_destinations.add(code[0x41000][1][0])
    assert P.scan(x,r)["cross_function"]["counts"]["copy_to_backbuffer"]==0

def test_no_duplicate_scan_for_summary(monkeypatch):
    from xbetune import internal_resolution as I
    x,r,_=separated();r.findings=[];r.surface_layouts=[]
    monkeypatch.setattr(P,"scan",lambda *a: (_ for _ in ()).throw(AssertionError("duplicate provenance pass")))
    assert I.summary(x,r)["counts"]["linear_layout"]==0
