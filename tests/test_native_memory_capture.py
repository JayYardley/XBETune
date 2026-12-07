import struct
import pytest
from xbetune import native_memory_capture as N,native_live as L
from xbetune.xbdm_reader import DebugError

class Monitor:
    def __init__(self):
        self.image="game";self.sha="b"*64;self.hashes=0;self.raw=bytearray(L.METRICS_BYTES)
        self.code=b"abc";self.memory_reads=0
    def running_image(self):return self.image
    def readable_regions(self):return None
    def hash_running_xbe(self,*a,**k):self.hashes+=1;return self.sha
    def read_probe_bytes(self,va,n,regions):
        if va==0x10000:return self.code
        self.memory_reads+=1
        return self.raw[va-0x20000:va-0x20000+n]

def stream():return N.Stream("a"*64,"b"*64,"memory_timing_observation",100,0x20000,
                             [(0x10000,b"abc")],[(0x10000,b"abc")])

def set_metrics(m,n=1,free=1000):
    struct.pack_into("<I",m.raw,0,n*30)
    struct.pack_into("<I",m.raw,24,n)
    struct.pack_into("<11I",m.raw,L.STATE_HEADER,1,16384,free,free,n,0,0,0,0,0,0)

def test_stream_reads_only_reconstructed_addresses_and_checks_boundaries():
    m=Monitor();s=stream();s.begin(m)
    set_metrics(m)
    assert s.poll(m)["available_pages"]==1000
    assert m.hashes==1
    s.end(m);assert m.hashes==2
    m.code=b"def"
    with pytest.raises(DebugError):s.poll(m)
    m.code=b"abc";m.sha="c"*64
    with pytest.raises(DebugError):s.end(m)

def test_locked_sample_not_recorded():
    m=Monitor();s=stream();s.begin(m);set_metrics(m)
    m.raw[4]=1
    assert s.poll(m) is None

def document():
    rows=[];minimum=1000
    for stage,free in zip(N.STAGES,(1000,600,950)):
        minimum=min(minimum,free)
        for _ in range(12):
            n=len(rows)+1
            rows.append(dict(elapsed_ms=n*1000,stage=stage,total_physical_pages=16384,
                             available_pages=free,minimum_available_pages=minimum,
                             memory_samples=n,presentation_entries=n*30,missed_polls=0))
    return dict(schema=N.SCHEMA,run_id="a"*32,source_sha256="a"*64,patched_sha256="b"*64,
                kind="memory_timing_observation",end_state="finished",boundary_identity_verified=True,rows=rows,missed_polls=0)

def test_stage_relative_memory_and_missing_coverage():
    d=document();s=N.summarize(d)
    assert s["movie"]["pre_to_movie_dip_bytes"]==400*4096
    assert s["movie"]["post_minus_pre_median_bytes"]==-50*4096
    assert not s["patch_qualification_authorized"]
    for r in d["rows"][12:]:r["elapsed_ms"]+=5000
    assert N.summarize(d)["movie"] is None

def test_regressed_counters_or_fake_identity_refused():
    d=document();d["rows"][2]["memory_samples"]=1
    with pytest.raises(ValueError):N.validate(d)
    d=document();d["end_state"]="failed"
    with pytest.raises(ValueError):N.validate(d)

def test_record_independent_publications_and_finish():
    m=Monitor();s=stream();t=[0.0];calls=[0]
    def sleep(x):t[0]+=x
    old=s.poll
    def poll(*a,**kw):
        calls[0]+=1;set_metrics(m,calls[0],1000)
        return old(*a,**kw)
    s.poll=poll
    r=N.record(s,m,stage=lambda:N.STAGES[0],finish=lambda:calls[0]>=4,
               clock=lambda:t[0],sleep=sleep)
    assert r["capture"]["end_state"]=="finished" and len(r["capture"]["rows"])==4
    assert m.hashes==2 and r["summary"]["movie"] is None


def test_one_documented_boundary_discard_is_not_transport_loss():
    d=document()
    for r in d["rows"][12:]:r["elapsed_ms"]+=1000;r["missed_polls"]=1
    d["missed_polls"]=1
    assert N.summarize(d)["movie"] is None
    d["boundary_discards"]=[{"elapsed_ms":13000,"from":"gameplay_before","to":"fmv","missed_poll":1}]
    v=N.summarize(d)
    assert v["movie"] is not None and v["segments"][1]["boundary_discards"]==1
    assert v["segments"][1]["missed_polls"]==1
    for r in d["rows"][12:]:r["elapsed_ms"]+=3000
    assert N.summarize(d)["movie"] is None

def test_boundary_discard_cannot_mask_unrelated_or_multiple_losses():
    d=document()
    for r in d["rows"][12:]:r["missed_polls"]=2
    d["missed_polls"]=2
    e={"elapsed_ms":12500,"from":"gameplay_before","to":"fmv","missed_poll":1}
    d["boundary_discards"]=[e]
    assert N.summarize(d)["movie"] is None
    d["boundary_discards"]=[e,e]
    with pytest.raises(ValueError,match="transition identity"):N.validate(d)
    d["boundary_discards"]=[{**e,"elapsed_ms":3000}]
    assert N.summarize(d)["movie"] is None
