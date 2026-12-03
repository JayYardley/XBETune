import struct,pytest
from types import SimpleNamespace
from xbetune import correlated_trace as C,presentation_trace as P
from xbetune.patch import PatchError
from tests.test_engine_experiments import instructions

def records(changed=False,reset=False):
    rows=[];t=1000;count=0
    for i in range(P.CAPACITY):
        if i==10:t+=300;count+=1
        else:t+=100
        n=0 if reset and i==11 else count
        rows.append(struct.pack("<IIIIIIII",2 if changed and i==10 else 1,t,0,0,n,n,0,0))
    return b"".join(rows)

def test_correlation_and_rejection():
    s=C.summarize(records())
    assert s["long_intervals"]==1 and s["allocation_activity_intervals"]==1
    assert s["long_intervals_with_allocation_activity"]==1
    assert s["selected_allocation_entries"]==1
    for raw in (records(changed=True),records(reset=True),records()[:-1]):
        with pytest.raises(PatchError):C.summarize(raw)

def test_correlated_stub_preserves_tail_and_has_bounded_snapshot():
    base=0x20000;target=0x21000
    raw=P.blob(base,target,0x30000,120,allocation_storage=0x40000)
    ins=instructions(raw,base)
    assert raw[:2]==b"\x9c\x60" and raw[-7:-5]==b"\x61\x9d"
    assert ins[-1].mnemonic=="jmp" and int(ins[-1].op_str,16)==target
    assert sum(i.mnemonic=="rdtsc" for i in ins)==1
    assert sum("cmpxchg" in i.mnemonic for i in ins)==1
    assert all(int(i.op_str,16) in {j.address for j in ins} for i in ins[:-1] if i.mnemonic.startswith("j"))
    assert any(i.mnemonic=="shl" and i.op_str=="eax, 5" for i in ins)

def test_allocator_choice_refuses_ambiguous_and_incomplete(monkeypatch):
    lead=SimpleNamespace(call=0x20000,ordinal=165,context="graphics_context")
    monkeypatch.setattr(C,"inventory",lambda x,r:([lead,lead],False))
    with pytest.raises(PatchError,match="Multiple"):C.select_allocator(None,None)
    monkeypatch.setattr(C,"inventory",lambda x,r:([lead],True))
    with pytest.raises(PatchError,match="Incomplete"):C.select_allocator(None,None)
    monkeypatch.setattr(C,"inventory",lambda x,r:([lead],False))
    monkeypatch.setattr(C.A,"import_at",lambda x,r,c:(b"",0x30000,165))
    assert C.select_allocator(None,None)==(lead,0x30000)
