import struct
from xbetune import native_live as L
from tests.test_native_overlay import emulator,RAM

def test_live_panel_missing_imports_still_renders():
    vm,call=emulator("xbt_native_live_tick")
    assert call(RAM,0,0,0)==1
    result=L.decode(bytes(vm.mem_read(RAM,L.STATE_HEADER)))
    assert result["panel_updates"]==1 and result["private_panel_rendered"]
    assert result["presentation_calls_per_second"] is None and result["free_ram_mib"] is None
    assert bytes(vm.mem_read(RAM+L.PANEL_OFFSET+8*256+8*2,2))==b"\x1f\xf8"
    assert call(RAM,0,0,0)==0
    assert L.decode(bytes(vm.mem_read(RAM,L.STATE_HEADER)))["panel_updates"]==1

def test_decode_reports_call_rate_not_completed_frames():
    v=[0]*39;v[2]=1;v[6]=3;v[9]=60;v[10]=22;v[11]=64;v[12]=21;v[13]=16
    d=L.decode(struct.pack("<39I",*v))
    assert d["presentation_calls_per_second"]==60 and d["total_ram_mib"]==64
    assert not d["visible_pixels_verified"]


def test_headless_sampler_does_not_touch_raster():
    vm,call=emulator("xbt_native_metrics_tick")
    vm.mem_write(RAM+L.PANEL_OFFSET,b"\x5a"*L.PANEL_BYTES)
    assert call(RAM,0,0,0)==1
    result=L.decode_metrics(bytes(vm.mem_read(RAM,L.METRICS_BYTES)))
    assert result["metrics_sampled"] and not result["memory_sample_valid"]
    assert result["free_ram_mib"] is None
    assert bytes(vm.mem_read(RAM+L.PANEL_OFFSET,L.PANEL_BYTES))==b"\x5a"*L.PANEL_BYTES

def test_headless_pages_exact():
    v=[0]*50;v[6]=3;v[39:44]=[1,16384,2100,2000,3]
    d=L.decode_metrics(struct.pack("<50I",*v))
    assert d["memory_sample_valid"] and d["minimum_available_pages"]==2000
    v[42]=2200
    assert not L.decode_metrics(struct.pack("<50I",*v))["memory_sample_valid"]
