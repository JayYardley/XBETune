import pytest,struct
from xbetune import allocation_reorder as O,allocation_dependencies as D,allocation_consumers as C
from xbetune.patch import PatchError
from xbetune.runtime_graphics import checked_session
from xbetune.allocation_order_probe import capture,SAMPLE_BYTES
from tests.test_allocation_dependencies import image
from tests.synth import TEXT,DATA,RDATA

def test_evidence_requires_matching_contiguous_failure():
    M=1048576
    rows=[(1,2*M,0,0),(2,2*M,0,0x12345678),(3,4*M,0,0),(4,4*M,1,0)]
    trace=(struct.pack("<II",4,0)+b"".join(struct.pack("<IIII",*r) for r in rows)).ljust(SAMPLE_BYTES,b"\0")
    pressure=struct.pack("<14I",2,4*M,0,0,0,0,0,16384,2048,0,0,0,0,3)
    raw=trace+pressure
    sample=capture(lambda va,n:raw[va:va+n],0,track_release=True,pressure_ordinal=165)
    assert O.evidence(sample,64)==(2*M,4*M)
    with pytest.raises(PatchError):O.evidence(sample,128)
    with pytest.raises(PatchError):O.evidence({**sample,"failure_pressure":None},64)

def test_exact_reorder_and_atomic_bytes(monkeypatch):
    x,res,rows=image()
    audits,limited=D.audit(x,res,rows)
    assert not limited and len(audits)==1
    a=audits[0]
    monkeypatch.setattr(D,"audit",lambda *_:(audits,False))
    monkeypatch.setattr(C,"scan",lambda *_:({slot:[C.Reference(store,"expected_store")] for slot,store in zip(a.slots,a.stores)},False))
    res.funcs[TEXT].va=TEXT
    edits=O.build(x,res,a.earlier,a.later,(2*1048576,4*1048576),cave=TEXT+0xd00)
    body=edits[0].new;old=x.read_va(a.earlier-5,32)
    assert body[:11]==old[16:27] and body[11:13]==b"\x9c\x60" and body[13:29]==old[:16]
    assert body[29:31]==b"\x61\x9d" and body[31:36]==old[27:32]
    trial=checked_session(x,edits)
    assert trial.xbe.read_va(a.earlier-5,1)==b"\xe9"
    assert trial.xbe.read_va(TEXT+0xd00,len(body))==body
    with pytest.raises(PatchError):O.build(x,res,a.earlier,a.later,(4*1048576,2*1048576),cave=TEXT+0xd00)
    res.branch_destinations.add(a.later)
    with pytest.raises(PatchError):O.build(x,res,a.earlier,a.later,(2*1048576,4*1048576),cave=TEXT+0xd00)


def test_explicit_constraint_checks():
    M=1048576
    args=((2*M,0,0xffffffff,0,4),(4*M,0,0xffffffff,0,4))
    stats={"allocator_ordinal":166,"physical_window_bytes":0x100000000,"alignment_bytes":0,"constraint_class":"window_not_disproven"}
    O.check_constraints(args,64,stats)
    with pytest.raises(PatchError):O.check_constraints((args[0],(4*M,0,0xffffffff,4096,4)),64,stats)
    small=((2*M,0,5*M-1,0,4),(4*M,0,5*M-1,0,4))
    with pytest.raises(PatchError):O.check_constraints(small,64,{**stats,"physical_window_bytes":5*M})
    with pytest.raises(PatchError):O.check_constraints(args,64,{**stats,"physical_window_bytes":64*M})
    aligned=((2*M,0,9*M-1,8*M,4),(4*M,0,9*M-1,8*M,4))
    with pytest.raises(PatchError):O.check_constraints(aligned,64,{**stats,"physical_window_bytes":9*M,"alignment_bytes":8*M})

def test_explicit_ordering_preserves_all_arguments(monkeypatch):
    from types import SimpleNamespace
    from tests.test_allocation_lifetime import fixture
    from xbetune.xbe import Xbe
    from xbetune.disasm import disasm
    from xbetune.allocation_order import Order
    x,_,_,_=fixture(166)
    M=1048576
    def block(size,slot):
        return b"\x6a\x04\x6a\x00\x6a\xff\x6a\x00\x68"+struct.pack("<I",size)+b"\xff\x15"+struct.pack("<I",RDATA+8)+b"\xa3"+struct.pack("<I",slot)
    a=block(2*M,DATA+0xc00);b=block(4*M,DATA+0xc04);code=a+b+b"\xc3"
    raw=bytearray(x.data);raw[0x1000:0x1000+len(code)]=code;x=Xbe(bytes(raw))
    first=TEXT+13;later=TEXT+len(a)+13
    res=SimpleNamespace(funcs={TEXT:SimpleNamespace(va=TEXT,size=len(code),kernel_calls=[(first,166,""),(later,166,"")],calls=[])},branch_destinations=set(),xrefs={},disasm_function=lambda _:disasm(code,TEXT))
    rows=[Order(first,later,2*M,4*M,"surface_link")];audits,limited=D.audit(x,res,rows)
    assert not limited and audits[0].status=="local_independent_blocks"
    monkeypatch.setattr(D,"audit",lambda *_:(audits,False))
    res.func_at=lambda va:res.funcs[TEXT] if TEXT<=va<TEXT+len(code) else None
    stats={"allocator_ordinal":166,"physical_window_bytes":0x100000000,"alignment_bytes":0,"constraint_class":"window_not_disproven"}
    edits=O.build(x,res,first,later,(2*M,4*M),TEXT+0xd00,ordinal=166,ram=64,statistics=stats)
    assert edits[0].new[:-5]==b[:-5]+b"\x9c\x60"+a+b"\x61\x9d"+b[-5:]
    trial=checked_session(x,edits)
    assert trial.xbe.read_va(TEXT,1)==b"\xe9"
    with pytest.raises(PatchError):O.build(x,res,first,later,(2*M,4*M),TEXT+0xd00,ordinal=166,ram=64,statistics={**stats,"alignment_bytes":4096})


def test_bounded_early_reservation_across_initialization(monkeypatch):
    M=1048576;gap=b"\xc7\x05"+struct.pack("<II",DATA+0xc08,1)
    x,res,rows=image(gap=gap)
    audits,limited=D.audit(x,res,rows)
    a=audits[0];assert a.status=="local_initialization_gap"
    monkeypatch.setattr(D,"audit",lambda *_:(audits,False))
    res.funcs[TEXT].va=TEXT
    res.func_at=lambda va:res.funcs[TEXT] if TEXT<=va<TEXT+res.funcs[TEXT].size else None
    edits=O.build(x,res,a.earlier,a.later,(2*M,4*M),TEXT+0xd00)
    old=edits[1].expected;body=edits[0].new
    assert old[16:26]==gap
    assert body[:-5]==old[26:37]+b"\x9c\x60"+old[:26]+b"\x61\x9d"+old[37:]
    trial=checked_session(x,edits)
    assert trial.xbe.read_va(TEXT,1)==b"\xe9"
    res.branch_destinations.add(TEXT+16)
    with pytest.raises(PatchError):O.build(x,res,a.earlier,a.later,(2*M,4*M),TEXT+0xd00)
