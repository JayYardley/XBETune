import copy
import json
import struct
import uuid

import pytest

from xbetune import companion_capture as c
from xbetune import companion_session as s

TITLE = 123
KEY = bytes(range(32))


class Clock:
    now = 0
    def __call__(self):
        return self.now


def scope(variant="baseline", candidate="b"):
    return dict(title_id=TITLE, source_sha256="a"*64, candidate_sha256=candidate*64,
        ini_sha256="c"*64, environment="original_xbox", ram_mb=64, cpu_mhz=733,
        scenario="mission10", instrumentation="xbt1-v1", variant=variant)


def make(variant="baseline", candidate="b"):
    cfg=scope(variant,candidate)
    clock=Clock()
    session=s.Session(s.Expected(TITLE,cfg["candidate_sha256"]),KEY,clock=clock)
    recorder=c.Recorder(session,cfg,clock=clock)
    hello=s.HELLO.pack(TITLE,bytes.fromhex(cfg["candidate_sha256"]),1)
    session.accept(s.encode_frame(KEY,session.challenge,1,0,hello))
    return session,recorder,clock


def add(session, recorder, clock, seq, free=1000, frame=33333, producer_seq=None):
    clock.now += 1
    sample=struct.pack("<4sHH14I",b"XBT1",1,64,seq if producer_seq is None else producer_seq,
        TITLE,15,int(clock.now*1000),16384,free,free,10,10,10,10,frame,5838,4096)
    session.accept(s.encode_frame(KEY,session.challenge,3,seq+1,sample))
    return recorder.observe()


def run(variant="baseline", candidate="b", free=1000, frame=33333):
    session,r,clock=make(variant,candidate)
    r.mark("fmv")
    for i in range(12):
        assert add(session,r,clock,i,free,frame)
    return r.finish()


def test_capture_comparison_and_roundtrip(tmp_path):
    a,b=run(),run("movie565","d",1200,35000)
    p=tmp_path/"capture.json"
    c.save(p,a)
    assert c.load(p)==a
    with pytest.raises(FileExistsError):
        c.save(p,b)
    raw=p.read_text()
    assert "challenge" not in raw and KEY.hex() not in raw
    r=c.compare(a,b)
    seg=r["segments"][0]
    assert seg["memory_comparable"] and seg["frame_comparable"]
    assert seg["minimum_sampled_free_delta_bytes"]==200*4096
    assert seg["sampled_p95_frame_delta_us"]==1667
    assert "investigate_movie_texture_and_decoder_lifetimes" in seg["research_hints"]
    assert not r["patch_qualification_authorized"]
    assert not r["memory_reclamation_authorized"]


def test_only_one_row_per_sample():
    session,r,clock=make()
    assert not r.observe()
    assert add(session,r,clock,0)
    assert not r.observe()
    session.accept(s.encode_frame(KEY,session.challenge,2,2))
    assert not r.observe()
    assert len(r.finish()["rows"])==1


def test_disconnected_or_stale_capture_never_comparable():
    session,r,clock=make("candidate","d")
    r.mark("fmv")
    for i in range(12):
        add(session,r,clock,i)
    clock.now+=6
    assert not r.observe()
    b=r.finish()
    assert b["end_state"]=="stale"
    assert not c.compare(run(),b)["segments"][0]["memory_comparable"]


def test_skipped_and_missing_samples():
    session,r,clock=make("candidate","d")
    r.mark("fmv")
    for i in range(12):
        add(session,r,clock,i,producer_seq=i+(i>=5))
    b=r.finish()
    assert c.summarize(b)["segments"][0]["producer_sample_loss"]==1
    assert not c.compare(run(),b)["segments"][0]["frame_comparable"]
    b["rows"].pop(2)
    assert c.summarize(b)["segments"][0]["host_sample_loss"]==1


@pytest.mark.parametrize("field,value", [("ram_mb",128),("cpu_mhz",1400),
    ("environment","xemu"),("instrumentation","other"),("scenario","other"),
    ("source_sha256","e"*64)])
def test_scope_mismatch(field,value):
    a,b=run(),run("candidate","d")
    b["scope"][field]=value
    with pytest.raises(c.CompanionError):
        c.compare(a,b)


def test_comparison_regression_hints_and_no_qualification():
    r=c.compare(run(),run("candidate","d",800,40000))
    assert set(r["segments"][0]["research_hints"])=={
        "investigate_movie_texture_and_decoder_lifetimes",
        "investigate_lower_sampled_memory_headroom",
        "investigate_sampled_frame_time_regression"}
    assert not r["timing_compatibility_verified"]


@pytest.mark.parametrize("key,value", [("elapsed_ms",-1),("free_bytes",123),
    ("kernel_build",0),("stage","arbitrary"),("physical_bytes",0),
    ("sample",0),("missing",-1)])
def test_untrusted_import(key,value):
    a=run()
    a["rows"][0][key]=value
    with pytest.raises(c.CompanionError):
        c.validate(a)


def test_repeated_stage_not_merged_and_stage_mismatch():
    session,r,clock=make()
    r.mark("fmv")
    add(session,r,clock,0)
    r.mark("fmv")
    add(session,r,clock,1)
    assert len(c.summarize(r.finish())["segments"])==2
    with pytest.raises(c.CompanionError):
        c.compare(r.finish(),run("candidate","d"))


def test_short_and_missing_measurement_not_comparable():
    a,b=run(),run("candidate","d")
    b["rows"]=b["rows"][:4]
    assert not c.compare(a,b)["segments"][0]["memory_comparable"]
    b=run("candidate","d")
    b["rows"][4]["free_bytes"]=None
    result=c.compare(a,b)["segments"][0]
    assert not result["memory_comparable"] and result["frame_comparable"]


def test_duplicate_keys_and_extra_fields(tmp_path):
    p=tmp_path/"bad.json"
    p.write_text('{"schema":"a","schema":"b"}')
    with pytest.raises(c.CompanionError):
        c.load(p)
    a=run()
    a["pairing_key"]=KEY.hex()
    with pytest.raises(c.CompanionError):
        c.validate(a)


def test_same_run_and_no_change():
    a=run()
    with pytest.raises(c.CompanionError):
        c.compare(a,a)
    b=copy.deepcopy(a)
    b["run_id"]=uuid.uuid4().hex
    b["scope"]["variant"]="candidate"
    with pytest.raises(c.CompanionError):
        c.compare(a,b)


def test_finish_idempotent():
    session,r,clock=make()
    add(session,r,clock,0)
    assert r.finish()==r.finish("failed")
    with pytest.raises(c.CompanionError):
        r.mark("menu")

def test_unobserved_tail_and_unobserved_stage_are_incomplete():
    session,r,clock=make()
    add(session,r,clock,0)
    clock.now+=1
    packet=struct.pack("<4sHH14I",b"XBT1",1,64,1,TITLE,15,2000,
        16384,1000,1000,10,10,10,10,33333,5838,4096)
    session.accept(s.encode_frame(KEY,session.challenge,3,2,packet))
    with pytest.raises(c.CompanionError,match="pending"):
        r.mark("fmv")
    assert r.finish()["end_state"]=="incomplete"
    session,r,clock=make()
    add(session,r,clock,0)
    r.mark("fmv")
    assert r.finish()["end_state"]=="incomplete"


def test_fmv_transition_is_observed_not_heap_saving():
    # Use valid lifetime minimum retained after FMV, not a phase reset.
    session,r,clock=make()
    seq=0
    for stage,free,minimum in (("gameplay",1000,1000),("fmv",600,600),("gameplay",950,600)):
        r.mark(stage)
        for i in range(12):
            clock.now+=1
            raw=struct.pack("<4sHH14I",b"XBT1",1,64,seq,TITLE,15,
                int(clock.now*1000),16384,free,minimum,10,10,10,10,33333,5838,4096)
            session.accept(s.encode_frame(KEY,session.challenge,3,seq+1,raw))
            assert r.observe()
            seq+=1
    doc=r.finish()
    x=c.summarize(doc)["fmv_transitions"][0]
    assert x["coverage"] and x["research_only"]
    assert x["pre_gameplay_to_fmv_min_drop_bytes"]==400*4096
    assert x["fmv_min_to_post_gameplay_recovery_bytes"]==350*4096
    assert x["post_minus_pre_gameplay_median_bytes"]==-50*4096
    doc["end_state"]="incomplete"
    x=c.summarize(doc)["fmv_transitions"][0]
    assert not x["coverage"] and x["pre_gameplay_to_fmv_min_drop_bytes"] is None
