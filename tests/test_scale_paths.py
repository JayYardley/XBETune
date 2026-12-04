from types import SimpleNamespace as S
from xbetune import scale_paths as P
from xbetune.symbols import SIGS

def fixture(monkeypatch):
    names=[P.SCALE,P.TEXTURE,P.DRAW,"D3DDevice_Present"]
    addrs={n:0x30000+i*0x100 for i,n in enumerate(names)}
    symbols={v:S(base=k,ltcg=False,sig=SIGS[k]) for k,v in addrs.items()}
    x=S(sha256=lambda:"a"*64,section_of_va=lambda va:S(executable=True,flags=2,vaddr=0x10000,vsize=4096,raw_size=4096))
    monkeypatch.setattr(P,"_checked_immediate",lambda *a:True)
    ops=[]
    def call(n,args):
        ops.extend(("push",a) for a in reversed(args));ops.append(("call",hex(addrs[n])))
    call(P.SCALE,["0x3f800000","0x3f000000"])
    call(P.TEXTURE,["0","dword ptr [0x20000]"])
    call(P.DRAW,["5","4","0x20004","24"])
    call("D3DDevice_Present",["0","0","0","0"])
    ins=[(0x10000+i*5,5,m,o) for i,(m,o) in enumerate(ops)]
    f=S(size=len(ins)*5,calls=[(a,int(o,16)) for a,_,m,o in ins if m=="call"])
    res=S(xbe=x,funcs={0x10000:f},symbols=symbols,branch_destinations=set(),disasm_function=lambda a:ins)
    return x,res,ins

def test_scaling_path_recognition(monkeypatch):
    x,r,ins=fixture(monkeypatch);v=P.scan(x,r)
    assert v["rows"][0]["factors"]==[1.,.5]
    assert v["counts"]["nonunit_scale_pairs"]==v["counts"]["textured_quad_leads"]==1
    assert P.clean(v)==P.summary(x,r)
    r.symbols[0x30000].ltcg=True
    assert P.scan(x,r)["counts"]["scale_calls"]==0

def test_ambiguous_literal_and_branch(monkeypatch):
    x,r,ins=fixture(monkeypatch)
    a,n,m,o=ins[0];ins[0]=(a,n,m,"0x7fc00000")
    assert P.scan(x,r)["counts"]["literal_scale_pairs"]==0
    r.branch_destinations.add(ins[-5][0])
    assert P.scan(x,r)["counts"]["textured_quad_leads"]==0

def test_missing_function_data_is_incomplete():
    x=S(sha256=lambda:"a"*64)
    assert P.scan(x,S(xbe=x))["truncated"]
