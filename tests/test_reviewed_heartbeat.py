import struct
import pytest
from xbetune.reviewed_heartbeat import ReviewedHeartbeat,DebugError

class FakeMonitor:
    def __init__(self):
        self.path="D:\\default.xbe"
        self.sock=self;self.sent=[];self.memory={0x11000:b"code",0x12000:bytes(32)}
        self.protect=4;self.reply=200;self.closed=False
    def running_image(self):return self.path
    def readable_regions(self):return [(0x11000,4096,0x20),(0x12000,4096,self.protect)]
    def read_probe_bytes(self,va,n,regions):
        for base,raw in self.memory.items():
            if base<=va and va+n<=base+len(raw):return raw[va-base:va-base+n]
        raise DebugError("Unexpected address")
    def sendall(self,raw):
        self.sent.append(raw)
        if self.reply==200:
            assert raw.startswith(b"setmem addr=0x00012000 data=")
            seq=bytes.fromhex(raw.decode().strip().split("=")[-1])
            assert len(seq)==4
            self.memory[0x12000]=seq+self.memory[0x12000][4:]
    def status(self):return self.reply,"fixture"
    def close(self):self.closed=True

def reviewed_fixture():
    # Exercise only the transport here. The constructor independently
    # reconstructs the overlay; generated machine code has separate tests.
    h=ReviewedHeartbeat.__new__(ReviewedHeartbeat)
    h.console_path="D:\\default.xbe";h.mailbox=0x12000
    h.candidate_sha256="a"*64;h.signatures=((0x11000,b"code"),)
    h.last_refresh=None
    return h

def test_refresh_only_dedicated_word_and_rate_limit():
    h=reviewed_fixture();m=FakeMonitor()
    r=h.refresh(m)
    assert r["sequence"]==1 and r["write_readback_verified"]
    assert not r["guest_connected_verified"] and not r["full_running_image_hash_verified"]
    assert m.sent==[b"setmem addr=0x00012000 data=01000000\r\n"]
    with pytest.raises(DebugError,match="rate"):h.refresh(m)
    h.last_refresh=None
    m.memory[0x12000]=struct.pack("<I",0xffffffff)+bytes(28)
    assert h.refresh(m)["sequence"]==1

@pytest.mark.parametrize("fault",["wrong_path","wrong_code","readonly","guard"])
def test_reject_before_write(fault):
    h=reviewed_fixture();m=FakeMonitor()
    if fault=="wrong_path":m.path="D:\\other.xbe"
    if fault=="wrong_code":m.memory[0x11000]=b"fail"
    if fault=="readonly":m.protect=2
    if fault=="guard":m.protect=0x104
    with pytest.raises(DebugError):h.refresh(m)
    assert not m.sent

def test_refused_write_closes_transport():
    h=reviewed_fixture();m=FakeMonitor();m.reply=400
    with pytest.raises(DebugError):h.refresh(m)
    assert m.closed and m.memory[0x12000]==bytes(32)

def test_explicit_review_is_required():
    with pytest.raises(DebugError,match="opt-in"):
        ReviewedHeartbeat(None,None,None,call=0,cave=0,state=0,clear=0,
                          width=640,height=480,mode="basic",console_path="D:\\default.xbe")

def test_live_telemetry_never_infers_actual_framebuffer_or_cpu():
    from xbetune.reviewed_heartbeat import decode_telemetry
    words=[0,1000,0,0,60,30,8,0,64,5,33,0xffffffff,12,2,0,0]
    data=struct.pack("<16I",*words)
    v=decode_telemetry(data,"advanced")
    assert v["presentation_calls_per_second"]==30 and v["kernel_free_ram_mib"]==8
    assert v["kernel_total_ram_mib"]==64 and v["last_presentation_interval_ms"]==33
    assert v["estimated_framebuffer_mib"]==12 and v["live_render_targets"] is None
    assert not v["actual_displayed_fps_verified"] and v["actual_cpu_usage_percent"] is None
    words[0]=1
    assert decode_telemetry(struct.pack("<16I",*words),"advanced") is None
    words[0]=0;words[6]=65
    with pytest.raises(DebugError):decode_telemetry(struct.pack("<16I",*words),"advanced")
    words[6]=0xffffffff
    assert decode_telemetry(struct.pack("<16I",*words),"advanced")["kernel_free_ram_mib"] is None

def test_physical_memory_context_is_bounded_not_gpu_attribution():
    from xbetune.reviewed_heartbeat import memory_context
    initial={"total_pages":16384,"available_pages":12000}
    overlay={"kernel_free_ram_mib":40,"kernel_total_ram_mib":64}
    ledger={"coverage_incomplete":False,"nominal_live_pixel_bytes":3686400}
    v=memory_context(initial,overlay,ledger)
    assert v["later_available_pages_range"]==[10240,10495]
    assert v["net_used_bytes_change_range"]==[1505*4096,1760*4096]
    assert v["nominal_tracked_surface_bytes"]==3686400
    assert not v["physical_gpu_attribution_verified"] and not v["simultaneous_samples"]
    assert memory_context(initial,{**overlay,"kernel_total_ram_mib":128},ledger) is None
    assert memory_context(initial,overlay,{**ledger,"coverage_incomplete":True})["nominal_tracked_surface_bytes"] is None

def test_read_only_overlay_observation_never_writes_mailbox():
    h=reviewed_fixture();m=FakeMonitor()
    h.mode="basic";h.state=h.mailbox;h.ledger_state=None
    m.memory[h.state]=struct.pack("<8I",0,1000,0,0,60,30,8,0)
    m.protect=2
    result=h.observe(m)
    assert result["overlay_telemetry"]["presentation_calls_per_second"]==30
    assert result["overlay_telemetry"]["kernel_free_ram_mib"]==8
    assert not result["write_readback_verified"] and not result["guest_connected_verified"]
    assert m.sent==[]
    m.memory[0x11000]=b"fail"
    with pytest.raises(DebugError):h.observe(m)
    assert m.sent==[]
