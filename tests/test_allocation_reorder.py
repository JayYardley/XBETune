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
