from xbetune.optimized_abi import signature,infer
from types import SimpleNamespace as N

def test_register_parameter_positions_and_cleanup():
    assert signature("Direct3D_CreateDevice_4__LTCG_eax1_ecx3")=={"stack_bytes":4,"register_parameters":{1:"eax",3:"ecx"}}
    assert signature("Foo_4__LTCG_eax1_ecx1") is None
    assert signature("Foo_5__LTCG_eax1") is None

def test_register_input_and_stack_cleanup():
    import pytest
    pytest.importorskip("capstone")
    from xbetune.disasm import disasm
    raw=bytes.fromhex("8bc883c101c20400") # mov ecx,eax; add ecx,1; ret 4
    va=0x11000
    r=N(funcs={va:N(name="Foo_4__LTCG_eax1",size=len(raw))},symbols={},xbe=N(read_va=lambda a,n:raw),disasm_function=lambda a:disasm(raw,va))
    assert infer(r,va)["register_live_ins"]==["eax"]
    assert infer(r,va)["status"]=="signature_correlated"
    r.funcs[va].name="Foo_8__LTCG_eax1"
    assert infer(r,va)["status"]=="conflict"
