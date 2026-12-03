import struct
import pytest
from xbetune import presentation_trace as T
from xbetune.patch import PatchError
from tests.test_engine_experiments import instructions

def records(step=100):
    return b"".join(struct.pack("<IIII",1,1000+i*step,0,0) for i in range(T.CAPACITY))

def test_trace_summary_and_refusals():
    s=T.summarize(records(),tsc_hz=1000000)
    assert s["median_ticks"]==100 and s["median_ms"]==.1 and s["interval_count"]==63
    for raw in (records()[:-1],bytes(T.CAPACITY*T.RECORD),records(0)):
        with pytest.raises(PatchError):T.summarize(raw)
    with pytest.raises(PatchError):T.summarize(records(),tsc_hz=float("nan"))

def test_trace_payload_tail_jump_and_bounds():
    base,target,storage=0x20000,0x21000,0x30000
    raw=T.blob(base,target,storage,120);ins=instructions(raw,base)
    assert raw[:2]==b"\x9c\x60" and raw[-7:-5]==b"\x61\x9d"
    assert ins[-1].mnemonic=="jmp" and int(ins[-1].op_str,16)==target
    assert sum("cmpxchg" in i.mnemonic for i in ins)==1
    assert sum(i.mnemonic=="rdtsc" for i in ins)==1
    addresses={i.address for i in ins}
    assert all(int(i.op_str,16) in addresses for i in ins[:-1] if i.mnemonic.startswith("j"))
    with pytest.raises(PatchError):T.blob(base,target,storage,1)

def test_capture_with_fake_monitor(tmp_path):
    from tests.test_engine_experiments import fixture
    from tests.synth import DATA
    from xbetune.runtime_graphics import checked_session
    x,res,call,cave=fixture("D3DDevice_Present")
    storage=DATA+0xa00
    off=x.va_to_off(storage);x.data[off:off+T.SIZE]=bytes(T.SIZE)
    # Synthetic fixture's section flags must match real preloaded requirement.
    for va in (call,cave,storage):
        sec=x.section_of_va(va)
        if not sec.flags&2:pytest.skip("fixture sections are not preloaded")
    recs=T.recipes(x,res,call,cave,storage)
    trace=object.__new__(T.Trace);trace.x=x;trace.skip=0;trace.addresses=(call,cave,storage)
    trace.session=checked_session(x,recs);trace.root=None
    trace.prepare(tmp_path/"trace",approved=True)
    data=struct.pack("<II",T.CAPACITY,0)+records()
    class Fake:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            assert n<=64
            if storage<=va<storage+len(data):return data[va-storage:va-storage+n]
            return trace.session.xbe.read_va(va,n)
    assert trace.capture(Fake())["median_ticks"]==100
    class Wrong(Fake):
        def read_probe_bytes(self,va,n,regions):
            if va==call:return bytes(n)
            return super().read_probe_bytes(va,n,regions)
    with pytest.raises(PatchError,match="Running title"):trace.capture(Wrong())
    trace.session.rollback_all()
    assert trace.session.xbe.data==x.data
