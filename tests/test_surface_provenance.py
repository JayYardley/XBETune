from types import SimpleNamespace as S
from xbetune import surface_provenance as P
from xbetune.symbols import SIGS

def fixture():
    names=["D3DDevice_CreateImageSurface","D3DDevice_GetBackBuffer","D3DDevice_CopyRects","D3DDevice_Present","D3DDevice_SetRenderTarget"]
    addresses={n:0x30000+i*0x100 for i,n in enumerate(names)}
    symbols={v:S(base=k,ltcg=False,sig=SIGS[k]) for k,v in addresses.items()}
    x=S(sha256=lambda:"a"*64,kernel_imports={},section_of_va=lambda va:S(executable=False,writable=True,flags=2,vaddr=0x20000,vsize=4096,raw_size=4096) if 0x20000<=va<0x21000 else None)
    ops=[]
    def call(name,args):
        ops.extend(("push",a) for a in reversed(args));ops.append(("call",hex(addresses[name])))
    call(names[0],["0x500","0x2d0","0x6","0x20000"])
    call(names[1],["0","0","0x20004"])
    call(names[4],["dword ptr [0x20000]","0"])
    call(names[2],["dword ptr [0x20000]","0","0","dword ptr [0x20004]","0"])
    call(names[3],["0","0","0","0"])
    ins=[(0x10000+i*5,5,m,o) for i,(m,o) in enumerate(ops)]
    f=S(size=len(ins)*5,calls=[(va,int(o,16)) for va,_,m,o in ins if m=="call"])
    res=S(xbe=x,funcs={0x10000:f},symbols=symbols,branch_destinations=set(),disasm_function=lambda va:ins)
    return x,res,ins

def test_same_function_copy_path():
    x,r,ins=fixture()
    v=P.scan(x,r)
    assert v["counts"]==dict.fromkeys(P.KEYS,1)
    assert "does not establish scaling" in v["interpretation"]
    assert P.clean(v)==P.summary(x,r)
    assert P.clean({**v,"counts":{**v["counts"],"copy_then_present":2}}) is None

def test_unknown_call_and_branch_destroy_provenance():
    x,r,ins=fixture()
    copy=next(va for va,_,m,o in ins if m=="call" and int(o,16)==0x30200)
    r.branch_destinations.add(copy-25)
    assert P.scan(x,r)["counts"]["copy_to_backbuffer"]==0
    r.branch_destinations.clear()
    r.symbols[0x30400].ltcg=True
    assert P.scan(x,r)["counts"]["copy_then_present"]==0
