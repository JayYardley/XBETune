import struct
from types import SimpleNamespace as N
from xbetune import camera_flow as C
from xbetune.disasm import disasm

def test_guarded_computed_ratio_is_not_a_patch_site():
    # Synthetic independent code sequence using the compiler unsigned
    # conversion idiom, different field offsets and addresses.
    va=0x11000; bias=0x24000; target=0x13000
    code=bytes.fromhex("8b411085c0db4110680000404668cdcccc3d7d06d805")+struct.pack("<I",bias)+bytes.fromhex("8b4114db411485c07d06d805")+struct.pack("<I",bias)+bytes.fromhex("def9518b4918d91c245152")
    code+=b"\xe8"+struct.pack("<i",target-(va+len(code)+5))
    ins=disasm(code,va)
    x=N(read_va=lambda a,n:struct.pack("<f",4294967296.0) if a==bias else None)
    rows=C.guarded_ratios(x,ins,target)
    assert len(rows)==1
    assert rows[0]["source_fields"]==[16,20]
    assert rows[0]["preserve_conversion_guards"] and not rows[0]["candidate_eligible"]
    assert not C.guarded_ratios(x,ins,target+4)
    wrong=N(read_va=lambda a,n:struct.pack("<f",32.0))
    assert not C.guarded_ratios(wrong,ins,target)
    assert not C.guarded_ratios(x,ins,target,{ins[2][0]})

def test_shared_add_subtract_is_not_a_cosmetic_border():
    va=0x22000
    ins=disasm(b"\xd8\x05"+struct.pack("<I",va)+b"\xd8\x25"+struct.pack("<I",va),0x11000)
    f=N(va=0x11000,size=12)
    res=N(xbe=N(read_va=lambda a,n:struct.pack("<f",32.0)),xrefs={va:[0x11000,0x11006]},
          func_at=lambda site:f,disasm_function=lambda site:ins)
    row=C.coordinate_offsets(res)["shared_add_subtract_constants"][0]
    assert row["decoded_add_count"]==row["decoded_subtract_count"]==1
    assert not row["removal_eligible"]
