from types import SimpleNamespace as NS
from xbetune import native_display_scope as S

def test_implicit_draw_and_default_present_exact_sequence(monkeypatch):
    fn=0x11000;draw=fn+10;present=draw+7
    ins=[(draw,5,"call","0x18000"),(draw+5,2,"push","0"),(present,5,"call","0x18100")]
    r=NS(funcs={},findings=[],disasm_function=lambda _:ins,xrefs={},branch_destinations=set())
    x=NS(read_va=lambda va,n:b"\x6a\x00" if va==draw+5 and n==2 else None)
    d=NS(func_va=fn)
    def calls(x,r,names):
        if names==(S.VP,):return {}
        if names==("D3DDevice_Present","D3DDevice_Swap"):return {present:("D3DDevice_Swap",fn)}
        return {draw:("D3DDevice_DrawVertices",fn)}
    monkeypatch.setattr(S,"calls",calls)
    from xbetune.graphics_contracts import inventory
    h=inventory(r)
    assert S.implicit_primary(x,r,d,h)
    r.branch_destinations.add(draw)
    assert not S.implicit_primary(x,r,d,h)
    r.branch_destinations.clear();r.branch_destinations.add(draw+5)
    assert not S.implicit_primary(x,r,d,h)
    r.branch_destinations.clear();h["counts"]["target_binding"]=1
    assert not S.implicit_primary(x,r,d,h)
