import struct
from types import SimpleNamespace as S
from xbetune import texture_composite_paths as T
from xbetune.symbols import SIGS

def fixture():
    symbols={0x30000+i*0x100:S(base=name,ltcg=False,sig=SIGS[name]) for i,name in enumerate(T.EXPECTED)}
    addresses={v.base:k for k,v in symbols.items()}
    vertices=b"".join(struct.pack("<6f",x,y,0.,1.,u,v) for x,y,u,v in
                      [(0,0,0,0),(1280,0,1,0),(0,720,0,1),(1280,720,1,1)])
    def sec(va):
        if 0x20000<=va<0x21000:return S(executable=False,writable=True,flags=2,vaddr=0x20000,vsize=4096,raw_size=4096)
        if 0x22000<=va<0x23000:return S(executable=False,writable=False,flags=2,vaddr=0x22000,vsize=4096,raw_size=4096)
        return None
    x=S(sha256=lambda:"a"*64,kernel_imports={},section_of_va=sec,read_va=lambda va,n:vertices if va==0x22000 and n==96 else None)
    ops=[]
    def call(name,*args):
        ops.extend(("push",a) for a in reversed(args));ops.append(("call",hex(addresses[name])))
    call("D3DDevice_CreateTexture","1024","576","1","1","6","0","0x20000")
    call("D3DTexture_GetSurfaceLevel2","dword ptr [0x20000]","0")
    ops.append(("mov","dword ptr [0x20004], eax"))
    call("D3DDevice_SetRenderTarget","dword ptr [0x20004]","0")
    call("D3DDevice_DrawVerticesUP","5","3","0x22000","24")
    call("D3DDevice_GetBackBuffer2","0")
    ops.append(("mov","dword ptr [0x20008], eax"))
    call("D3DDevice_SetRenderTarget","dword ptr [0x20008]","0")
    call("D3DDevice_SetTexture","0","dword ptr [0x20000]")
    call("D3DDevice_SetVertexShader","0x104")
    call("D3DDevice_SetPixelShader","0")
    call("D3DDevice_DrawVerticesUP","6","4","0x22000","24")
    call("D3DDevice_Swap","0")
    ins=[(0x10000+i*5,5,m,o) for i,(m,o) in enumerate(ops)]
    f=S(size=len(ins)*5,calls=[(va,int(o,16)) for va,_,m,o in ins if m=="call"])
    res=S(xbe=x,funcs={0x10000:f},symbols=symbols,branch_destinations=set(),disasm_function=lambda va:ins,
          findings=[S(category="resolution_setup",data={"linked":True,"width":1280,"height":720})])
    return x,res,ins,addresses

def test_linked_texture_composite_and_literal_quad():
    x,r,ins,a=fixture()
    result=T.scan(x,r)
    assert result["counts"]=={**dict.fromkeys(T.KEYS,1),"explicit_viewport_composite":0}
    assert not result["resize_authorized"]
    assert result["rows"][-1]["output_dimensions"]==[1280,720]

def test_unknown_calls_or_wrong_texture_break_identity():
    x,r,ins,a=fixture()
    bind=next(i for i,v in enumerate(ins) if v[2]=="call" and v[3]==hex(a["D3DDevice_SetTexture"]))
    va,n,m,o=ins[bind-2]
    ins[bind-2]=(va,n,m,"dword ptr [0x20004]")
    assert not T.scan(x,r)["counts"]["quad_present_leads"]
    x,r,ins,a=fixture()
    r.symbols[a["D3DTexture_GetSurfaceLevel2"]].ltcg=True
    assert not T.scan(x,r)["counts"]["render_to_texture"]

def test_geometry_mismatch_retains_only_conditional_path():
    x,r,ins,a=fixture()
    r.findings[0].data["width"]=640
    result=T.scan(x,r)
    assert result["counts"]["quad_present_leads"]==1
    assert result["counts"]["literal_fullscreen_quad_leads"]==0

def test_branch_join_discards_resource_identity():
    x,r,ins,a=fixture()
    r.branch_destinations.add(next(v[0] for v in ins if v[2]=="call" and v[3]==hex(a["D3DDevice_SetTexture"])))
    assert not T.scan(x,r)["counts"]["quad_present_leads"]
