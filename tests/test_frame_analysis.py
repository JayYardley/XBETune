from types import SimpleNamespace
from xbetune import frame_analysis as F
from xbetune.disasm import disasm
import struct

def test_timing_leads_are_contextual():
    raw=bytes.fromhex("0f31 d90500000300 83f801 75f3 c3")
    ins=disasm(raw,0x20000)
    class X:
        def section_of_va(self,va):return SimpleNamespace(executable=False,vaddr=0x30000,vsize=4096,raw_size=4096) if va==0x30000 else None
        def read_va(self,va,n):return struct.pack("<f",1/30) if va==0x30000 and n==4 else None
    fn=SimpleNamespace(va=0x20000,kernel_calls=[],calls=[])
    inv=F.Inventory();inv.instructions(X(),fn,ins)
    c=inv.summary()["counts"]
    assert c["timestamp_read"]==1 and c["fixed_step_lead"]==1
    assert c["timing_loop_lead"]==1
    assert F.clean(inv.summary())==inv.summary()
    inv=F.Inventory();inv.instructions(X(),fn,ins[1:])
    assert inv.summary()["counts"]["fixed_step_lead"]==0

def test_bounds_and_privacy(monkeypatch):
    monkeypatch.setattr(F,"MAX_INSNS",1)
    fn=SimpleNamespace(va=0x20000,kernel_calls=[],calls=[])
    inv=F.Inventory();inv.instructions(None,fn,[(0x20000,2,"rdtsc",""),(0x20002,1,"ret","")])
    assert inv.truncated and inv.insns==1
    v=inv.summary()
    assert F.clean({**v,"private_address":123})==v
    assert F.clean({**v,"instructions_scanned":2}) is None
