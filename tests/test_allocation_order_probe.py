import struct,json,pytest
from xbetune import allocation_order_probe as O,stage_probe,reports
from xbetune.runtime_graphics import checked_session
from xbetune.xbe import Xbe
from xbetune.analysis import Analyzer
from xbetune.xbdm_reader import DebugError
from tests.test_allocation_lifetime import fixture
from tests.synth import TEXT,DATA,RDATA
from tests.test_engine_experiments import instructions

def image():
    x,_,_,_=fixture()
    raw=bytearray(x.data)
    push=lambda n:b"\x68"+struct.pack("<I",n)
    call=b"\xff\x15"+struct.pack("<I",RDATA+8)
    code=b"\x55\x8b\xec"+push(4*1048576)+call+b"\x89\xc3"+push(2*1048576)+call+b"\x5d\xc3"
    raw[0x1000:0x1100]=code+b"\xcc"*(256-len(code))
    x=Xbe(bytes(raw))
    return x,Analyzer(x,symbols=False).run(),TEXT+8,TEXT+21

def test_two_hooks_capture_and_rollback(tmp_path):
    x,res,a,b=image();cave=TEXT+0xd00;storage=DATA+0xc00
    recipes,info,_=O.build(x,res,a,b,cave,storage)
    ins=instructions(recipes[0].new,cave)
    assert sum(i.mnemonic=="call" for i in ins)==2
    session=checked_session(x,recipes)
    path=tmp_path/"order.xbe";path.write_bytes(session.xbe.data)
    d=stage_probe.descriptor(x,session.xbe,path,a,cave,storage,O.MODE,pair_info=info)
    desc=tmp_path/"order.json";desc.write_text(json.dumps(d))
    raw=struct.pack("<18I",4,0,1,4194304,0,0,2,4194304,0,0,3,2097152,0,0,4,2097152,1,0)
    class Fake:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            if storage<=va<storage+len(raw):return raw[va-storage:va-storage+n]
            return session.xbe.read_va(va,n)
    sample=stage_probe.capture(desc,Fake())
    assert sample["entry_counts"]==[1,1] and sample["null_counts"]==[0,1]
    r={"patched_sha256":sample["patched_sha256"]}
    assert reports.add_probe_sample(r,sample)
    assert "patched_sha256" not in r["stage_probe"]
    assert O.clean({**r["stage_probe"],"null_counts":[0,0]}) is None
    class Wrong(Fake):
        def read_probe_bytes(self,va,n,regions):
            return bytes(n) if va==b else super().read_probe_bytes(va,n,regions)
    with pytest.raises(DebugError):stage_probe.capture(desc,Wrong())
    session.rollback_all();assert session.xbe.data==x.data

def test_reject_unmatched_and_uncommitted():
    for marker in (0,2):
        raw=struct.pack("<6I",1,0,marker,4096,0,0)
        with pytest.raises(DebugError):O.capture(lambda va,n:raw[va:va+n],0)


def test_release_matching_and_privacy():
    def trace(records,overflow=0):
        raw=struct.pack("<II",len(records),overflow)+b"".join(struct.pack("<IIII",*r) for r in records)
        return O.capture(lambda va,n:raw[va:va+n],0,track_release=True)
    a=0x12345678;M=1048576
    records=[(1,4*M,0,0),(2,4*M,0,a),(3,6*M,0,0),(4,6*M,1,0),(5,0,0,a)]
    s=trace(records)
    assert s["matched_releases"]==1 and s["lifetime_valid"]
    assert s["first_site_live_at_later_failures"]==[4*M]
    assert s["first_site_live_requested_bytes"]==0
    assert s["events"][-1]["allocation_event"]==1
    assert str(a) not in json.dumps(s)
    assert O.clean(s)==s
    assert O.clean({**s,"first_site_live_requested_bytes":M}) is None
    released=trace(records[:2]+records[4:]+records[2:4])
    assert released["first_site_live_at_later_failures"]==[0]
    bad=trace(records[:-1]+[(5,0,0,a+4)])
    assert not bad["lifetime_valid"] and bad["first_site_live_at_later_failures"] is None
    duplicate=trace(records[:2]+records[:2]+records[2:])
    assert not duplicate["lifetime_valid"]

def test_release_wrapper_is_one_original_kernel_call():
    ins=instructions(O.release_blob(TEXT+0xd00,RDATA+12,DATA+0xc00),TEXT+0xd00)
    assert sum(i.mnemonic=="call" for i in ins)==1
    assert ins[-1].mnemonic=="ret" and ins[-1].op_str=="4"


def test_pressure_sample_matches_specific_failure_and_strips_addresses():
    M=1048576
    rows=[(1,4*M,0,0),(2,4*M,0,0x12345678),(3,6*M,0,0),(4,6*M,1,0)]
    trace=struct.pack("<II",len(rows),0)+b"".join(struct.pack("<IIII",*r) for r in rows)
    trace=trace.ljust(O.SAMPLE_BYTES,b"\0")
    pressure=struct.pack("<14I",2,6*M,0,0x03ffffff,4096,4,0,16384,1024,0,0,0,0,3)
    raw=trace+pressure
    sample=O.capture(lambda va,n:raw[va:va+n],0,track_release=True,pressure_ordinal=166)
    assert sample["first_site_live_at_later_failures"]==[4*M]
    assert sample["failure_pressure"]["event_index"]==3
    stats=sample["failure_pressure"]["statistics"]
    assert stats["classification"]=="post_failure_aggregate_shortfall"
    assert "highest_physical" not in stats and "protect" not in stats
    assert O.clean(sample)==sample
    assert O.clean({**sample,"failure_pressure":{**sample["failure_pressure"],"event_index":2}}) is None
    assert O.clean({**sample,"failure_pressure":None}) is None
    with pytest.raises(DebugError):O.capture(lambda va,n:(trace+pressure[:-4]+struct.pack("<I",1))[va:va+n],0,track_release=True,pressure_ordinal=166)

def test_pressure_wrapper_has_only_existing_allocator_and_stats_calls():
    ins=instructions(O.blob(TEXT+0xd00,RDATA+8,DATA+0xc00,166,2,stats=RDATA+16),TEXT+0xd00)
    assert sum(i.mnemonic=="call" for i in ins)==2
    assert ins[-1].mnemonic=="ret"
    assert all(int(i.op_str,16) in {j.address for j in ins} for i in ins if i.mnemonic.startswith("j"))
