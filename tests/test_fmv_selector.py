from types import SimpleNamespace as N
from xbetune import fmv_selector as F

def body(base=0x20000):
    return [(base,1,"push","ebp"),(base+1,2,"mov","ebp, esp"),
        (base+3,4,"cmp","dword ptr [ebp + 0x14], 3"),
        (base+7,2,"je",hex(base+16)),
        (base+9,5,"mov","eax, 0x1e"),(base+14,2,"jmp",hex(base+21)),
        (base+16,5,"mov","eax, 0x11"),(base+21,1,"nop",""),
        (base+22,1,"pop","ebp"),(base+23,1,"ret","")]

def caller(base=0x30000,target=0x20000):
    return [(base,2,"push","0"),(base+2,1,"push","eax"),
        (base+3,1,"push","ecx"),(base+4,1,"push","edx"),
        (base+5,5,"call",hex(target)),(base+10,3,"add","esp, 0x10")]

def test_relocated_literal_diamond():
    for base in (0x20000,0x50000):
        r=F.diamonds(body(base))
        assert len(r)==1 and r[0]["argument_index"]==3
        assert r[0]["tested_selector"]==3 and r[0]["equal_literal"]==0x11
        assert r[0]["other_literal"]==0x1e

def test_wrong_branch_register_and_cleanup_refused():
    a=body();a[3]=(a[3][0],2,"je","0x20015")
    assert not F.diamonds(a)
    a=body();a[6]=(a[6][0],5,"mov","ecx, 0x11")
    assert not F.diamonds(a)
    a=body();a[-1]=(a[-1][0],3,"ret","0x10")
    assert not F.diamonds(a)

def test_literal_caller_and_unresolved_register():
    a=caller()
    assert F.caller_argument(a,0x30005,0x20000,3)["selector_value"]==0
    assert F.caller_argument(a,0x30005,0x20000,0) is None
    a[-1]=(a[-1][0],3,"add","esp, 0xc")
    assert F.caller_argument(a,0x30005,0x20000,3) is None

def test_unnamed_helper_inventory_never_authorizes():
    a,b=0x20000,0x30000
    x=N(sha256=lambda:"a"*64,read_va=lambda va,n:b"\x55\x8b\xec" if va==a else b"\x90"*n)
    res=N(xbe=x,funcs={a:N(size=24,name=None,calls=[]),b:N(size=13,name=None,calls=[(b+5,a)])},
          disasm_function=lambda va:body(a) if va==a else caller(b,a))
    r=F.inspect(x,res)
    assert len(r["leads"])==1
    lead=r["leads"][0]
    assert lead["literal_callers"][0]["selector_value"]==0
    assert not lead["movie_context_lead"] and not lead["patch_eligible"]
    assert not lead["all_callers_verified"] and not lead["decoder_conversion_verified"]

def test_identity_and_decode_budget(monkeypatch):
    x=N(sha256=lambda:"a"*64,read_va=lambda va,n:b"\x55\x8b\xec")
    res=N(xbe=N(sha256=lambda:"b"*64),funcs={})
    assert F.inspect(x,res)["status"]=="analysis_identity_unavailable"
    res.xbe=x;res.funcs={0x20000:N(size=24,name=None,calls=[])}
    res.disasm_function=lambda va:body()
    monkeypatch.setattr(F,"MAX_DECODE_BYTES",1)
    r=F.inspect(x,res)
    assert r["truncated"] and not r["leads"]


def test_adjacent_register_definition_and_join_refusal():
    a=caller()
    a[0]=(a[0][0],2,"push","ebx")
    a.insert(0,(a[0][0]-2,2,"xor","ebx, ebx"))
    r=F.caller_argument(a,0x30005,0x20000,3)
    assert r["selector_value"]==0 and r["definition_va"]==0x2fffe
    assert F.caller_argument(a,0x30005,0x20000,3,external_joins={0x30000}) is None
    a[0]=(a[0][0],2,"xor","ebx, ecx")
    assert F.caller_argument(a,0x30005,0x20000,3) is None

def test_local_named_format_consumer(monkeypatch):
    from xbetune import texture_composite_paths as T
    a=body()
    a=a[:7]+[(0x20015+i,1,"push","eax" if i==2 else "ecx") for i in range(7)]
    a.append((0x2001c,5,"call","0x40000"))
    a.append((0x20021,1,"ret",""))
    d=F.diamonds(a)[0]
    monkeypatch.setattr(T,"api",lambda res,t:"D3DDevice_CreateTexture" if t==0x40000 else None)
    assert F.format_consumer(a,d,N())["format_push_va"]==0x20017
    assert not F.format_consumer(a,d,N(branch_destinations={0x20017}))
    a[9]=(0x20017,1,"push","edx")
    assert F.format_consumer(a,d,N()) is None


def test_actual_machine_code_decodes_relocated_diamond():
    import pytest
    from xbetune import disasm
    if disasm.capstone is None:pytest.skip("Capstone unavailable")
    raw=bytes.fromhex("55 8b ec 83 7d 14 03 74 07 b8 1e000000 eb 05 b8 11000000 90 5d c3")
    for base in (0x20000,0x50000):
        rows=disasm.disasm(raw,base)
        assert rows==body(base)
        assert F.diamonds(rows)[0]["equal_literal"]==0x11

def test_invalid_instruction_shape_is_not_a_selector():
    a=body()
    a[7]=a[7][:3]
    assert F.diamonds(a)==[]
