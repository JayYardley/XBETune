from types import SimpleNamespace as N
import struct
from xbetune import fmv_resource_link as R
from xbetune import texture_composite_paths as T

TEX,SURF=0x60000,0x60004
CREATE,VIEW,LOCK,COPY=0x40000,0x41000,0x42000,0x43000

def code(base,specs):
    rows=[]
    for n,m,o in specs:rows.append((base,n,m,o));base+=n
    return rows

def fixture():
    a=code(0x20000,[(5,"push",hex(TEX)),(2,"push","0"),(1,"push","eax"),
        (2,"push","0"),(2,"push","1"),(1,"push","ecx"),(1,"push","edx"),(5,"call",hex(CREATE))])
    b=code(0x30000,[(2,"push","0"),(6,"push",f"dword ptr [{TEX:#x}]"),
        (5,"call",hex(VIEW)),(5,"mov",f"dword ptr [{SURF:#x}], eax")])
    c=code(0x35000,[(6,"push",f"dword ptr [{SURF:#x}]"),(5,"call",hex(LOCK)),(5,"call",hex(COPY))])
    raw={va:b"\xe8"+struct.pack("<i",int(o,0)-va-5) for ins in (a,b,c) for va,n,m,o in ins if m=="call"}
    sec=N(executable=False,writable=True,flags=2,vaddr=TEX,vsize=32,raw_size=32)
    x=N(sha256=lambda:"a"*64,section_of_va=lambda va:sec if TEX<=va<TEX+32 else None,
        kernel_imports={},read_va=lambda va,n:raw.get(va,b""))
    funcs={ins[0][0]:N(size=sum(v[1] for v in ins),calls=[(v[0],int(v[3],0)) for v in ins if v[2]=="call"]) for ins in (a,b,c)}
    res=N(xbe=x,funcs=funcs,disasm_function=lambda va:{a[0][0]:a,b[0][0]:b,c[0][0]:c}[va])
    s={"leads":[{"function_va":a[0][0],"local_format_consumer":{"call_va":a[-1][0],"format_push_va":a[2][0]},
        "literal_callers":[{"selector_value":0},{"selector_value":3}],"tested_selector":3,"equal_literal":0x11,"other_literal":0x1e}]}
    cp={"leads":[{"function_va":c[0][0],"lock_call_va":c[1][0],"copy_call_va":c[2][0],"conversion_value":3}]}
    return x,res,s,cp,a,b,c

def test_cross_function_slots_are_conditional(monkeypatch):
    monkeypatch.setattr(R,"api",lambda res,t:{CREATE:"D3DDevice_CreateTexture",VIEW:"D3DTexture_GetSurfaceLevel2"}.get(t))
    x,res,s,c,*_=fixture()
    r=R.inspect(x,res,s,c)
    assert len(r["links"])==1
    v=r["links"][0]
    assert v["locally_compatible_selector_values"]==[0]
    assert not v["selector_conversion_link_verified"] and not v["patch_eligible"]
    c["leads"][0]["conversion_value"]=10
    assert R.inspect(x,res,s,c)["links"][0]["locally_compatible_selector_values"]==[3]

def test_no_link_without_surface_view_or_exact_slot(monkeypatch):
    monkeypatch.setattr(R,"api",lambda res,t:"D3DDevice_CreateTexture" if t==CREATE else None)
    x,res,s,c,*_=fixture()
    assert not R.inspect(x,res,s,c)["links"]
    monkeypatch.setattr(R,"api",lambda res,t:{CREATE:"D3DDevice_CreateTexture",VIEW:"D3DTexture_GetSurfaceLevel2"}.get(t))
    x,res,s,c,a,b,lock=fixture()
    lock[0]=(lock[0][0],6,"push",f"dword ptr [{TEX:#x}]")
    assert not R.inspect(x,res,s,c)["links"]

def test_nonzero_level_and_branch_rejected():
    x,res,s,c,a,b,lock=fixture()
    assert R.view_slot(x,b,b[2][0],VIEW)
    assert not R.view_slot(x,b,b[2][0],VIEW,external_joins={b[1][0]})
    b[0]=(b[0][0],2,"push","1")
    assert not R.view_slot(x,b,b[2][0],VIEW)

def test_identity_and_cancellation(monkeypatch):
    x,res,s,c,*_=fixture()
    assert R.inspect(x,res,s,c,stopped=lambda:True)["truncated"]
    res.xbe=N(sha256=lambda:"b"*64)
    assert R.inspect(x,res,s,c)["status"]=="analysis_identity_unavailable"
