from types import SimpleNamespace as NS
import pytest
from xbetune import overlay_hooks as O
from xbetune.patch import PatchError

def fixture(two_targets=False):
    target=0x12000;other=0x13000
    funcs={0x11000:NS(va=0x11000,calls=[(0x11010,target),(0x11020,other if two_targets else target)],name=None),
           target:NS(va=target,calls=[],name="D3DDevice_Swap_4"),other:NS(va=other,calls=[],name="D3DDevice_Present")}
    return NS(funcs=funcs,symbols={},xrefs={},branch_destinations=set())

def test_group_same_callee_only(monkeypatch):
    r=fixture()
    monkeypatch.setattr(O,"direct_target",lambda x,res,c:(b"\xe8"+bytes(4),next(t for a,t in res.funcs[0x11000].calls if a==c)))
    assert len(O.presentation_group(None,r,multiple=True))==2
    with pytest.raises(PatchError):O.presentation_group(None,r)
    with pytest.raises(PatchError):O.presentation_group(None,fixture(True),multiple=True)
    r.branch_destinations.add(0x11011)
    with pytest.raises(PatchError):O.presentation_group(None,r,multiple=True)

def test_optimized_clear_requires_real_stack_shape(monkeypatch):
    r=fixture();va=0x14000;r.funcs[va]=NS(va=va,calls=[],name="D3DDevice_Clear_24")
    r.symbols[va]=NS(name="D3DDevice_Clear_24__LTCG",ltcg=True,lib="D3D8LTCG")
    monkeypatch.setattr(O,"stack_abi",lambda *a:None)
    assert not O.clear_candidates(r)
    r.funcs[0x11000].calls.append((0x11036,va))
    r.disasm_function=lambda fn:[(0x11030+i,1,"push","eax") for i in range(6)]+[(0x11036,5,"call","0x14000")]
    assert O.clear_candidates(r)==[va]
    r.symbols[va].name="D3DDevice_Clear_24__LTCG_eax1"
    assert not O.clear_candidates(r)
