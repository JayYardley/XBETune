from dataclasses import replace
from xbetune.adaptive_controller import Controller,Sample,LADDER
from xbetune.effective_state import coverage

def test_hysteresis_ack_and_generation():
    c=Controller(30,down_windows=2,up_windows=3,cooldown=1)
    s=Sample(1,0,LADDER[0],40,42,True,True,True,True,True)
    assert c.observe(s) is None
    assert c.observe(replace(s,sequence=1))==LADDER[1]
    assert c.observe(replace(s,sequence=2,raster=LADDER[1],gpu_ms=15,frame_ms=25)) is None
    for seq in (3,4):assert c.observe(replace(s,sequence=seq,raster=LADDER[1],gpu_ms=15,frame_ms=25)) is None
    assert c.observe(replace(s,sequence=5,raster=LADDER[1],gpu_ms=15,frame_ms=25))==LADDER[0]
    assert c.observe(replace(s,sequence=6,raster=LADDER[1])) is None and c.disabled

def test_no_cpu_bound_or_unknown_state_switch():
    c=Controller()
    s=Sample(1,0,LADDER[0],15,50,True,True,True,True,True)
    for i in range(20):assert c.observe(replace(s,sequence=i)) is None
    for i in range(20,40):assert c.observe(replace(s,sequence=i,gpu_ms=45,state_verified=False)) is None
    assert c.observe(replace(s,generation=2,sequence=0,raster=LADDER[1])) is None and c.disabled

def test_state_coverage_distinguishes_getter_and_effective_write():
    o={"viewport":{"generation":1,"source":"verified_effective_write","restorable":True,"complete":True},
       "vertex_constants":{"generation":1,"source":"getter","restorable":True,"complete":True}}
    assert not coverage(("viewport","vertex_constants"),o,1)["contract_satisfied"]
    assert coverage(("viewport",),o,1)["contract_satisfied"]
    assert not coverage(("viewport",),o,2)["contract_satisfied"]
    assert not coverage(("viewport",),o,1)["injection_authorized"]
