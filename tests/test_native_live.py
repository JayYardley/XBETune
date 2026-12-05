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
