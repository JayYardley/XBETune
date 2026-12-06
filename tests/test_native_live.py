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

def test_headless_sampler_reads_mock_kernel_at_passive_level():
    vm,call=emulator("xbt_native_metrics_tick")
    # stdcall MmQueryStatistics mock fills the exact 36-byte structure,
    # preserving the supplied Length. IRQL mock returns PASSIVE_LEVEL.
    clock=RAM+0x4000;query=RAM+0x4100;irql=RAM+0x4200
    values=RAM+0x4300
    vm.mem_write(values,struct.pack("<III",10000000,2345,0))
    vm.mem_write(clock,b"\xa1"+struct.pack("<I",values)+b"\x31\xd2\xc3")
    code=bytearray(b"\x8b\x4c\x24\x04")
    for i,value in enumerate((36,16384,2345,100,200,300,400,500,600)):
        if i==2:code+=b"\xa1"+struct.pack("<I",values+4)+b"\x89\x41\x08"
        else:code+=b"\xc7\x41"+bytes([i*4])+struct.pack("<I",value)
    code+=b"\x31\xc0\xc2\x04\x00"
    vm.mem_write(query,bytes(code));vm.mem_write(irql,b"\xa1"+struct.pack("<I",values+8)+b"\xc3")
    assert call(RAM,clock,query,irql)==1
    d=L.decode_metrics(bytes(vm.mem_read(RAM,L.METRICS_BYTES)))
    assert d["memory_sample_valid"] and d["available_pages"]==2345 and d["cache_pages"]==300
    assert d["minimum_available_pages"]==2345
    # A second one-second sample sees fewer free pages.
    vm.mem_write(values,struct.pack("<II",20000000,1234))
    assert call(RAM,clock,query,irql)==1
    d=L.decode_metrics(bytes(vm.mem_read(RAM,L.METRICS_BYTES)))
    assert d["minimum_available_pages"]==1234 and d["memory_samples"]==2
    # Elevated IRQL must not invoke the memory query.
    vm.mem_write(values,struct.pack("<III",30000000,1234,2))
    assert call(RAM,clock,query,irql)==1
    assert not L.decode_metrics(bytes(vm.mem_read(RAM,L.METRICS_BYTES)))["memory_sample_valid"]


def test_telemetry_imports_use_bounded_mixed_section_gap():
    from types import SimpleNamespace
    from xbetune.xbe import Xbe
    from xbetune.patch import PatchError
    from tests.synth import build,RDATA
    import pytest
    raw=bytearray(build())
    struct.pack_into("<I",raw,0x280+56,6)
    # Existing statistics ordinal, two missing imports, new terminator.
    struct.pack_into("<5I",raw,0x2000,0x80000003,0x800000b5,0,0,0)
    struct.pack_into("<I",raw,0x2014,0x12345678)
    x=Xbe(raw);analysis=SimpleNamespace(xbe=x,xrefs={},branch_destinations=set(),funcs={})
    y,recipes=L.telemetry_imports(x,analysis)
    assert len(recipes)==1 and len(recipes[0].new)==12
    assert y.kernel_imports=={**x.kernel_imports,RDATA+8:125,RDATA+12:103}
    assert y.read_va(RDATA+20,4)==x.read_va(RDATA+20,4)
    analysis.xrefs[RDATA+12]=[0x11000]
    with pytest.raises(PatchError):L.telemetry_imports(x,analysis)

def test_runtime_resolver_uses_exact_anchor_and_bounded_exports():
    vm,call=emulator("xbt_native_metrics_resolved_tick")
    base=0x80010000;vm.mem_map(base,0x10000)
    k=bytearray(0x10000);k[:2]=b"MZ"
    struct.pack_into("<I",k,60,0x80);k[0x80:0x86]=b"PE\0\0\x4c\x01"
    k[0x98:0x9a]=b"\x0b\x01"
    struct.pack_into("<I",k,0x98+56,len(k));struct.pack_into("<II",k,0x98+96,0x1000,0x100)
    struct.pack_into("<II",k,0x1010,1,378);struct.pack_into("<I",k,0x101c,0x2000)
    for ordinal,offset in ((103,0x4000),(125,0x4100),(181,0x4200)):
        struct.pack_into("<I",k,0x2000+(ordinal-1)*4,offset)
    k[0x4000:0x4003]=b"\x31\xc0\xc3"
    k[0x4100:0x4108]=b"\xb8"+struct.pack("<I",10000000)+b"\x31\xd2\xc3"
    code=bytearray(b"\x8b\x4c\x24\x04")
    for j,value in enumerate((36,16384,2345,100,200,300,400,500,600)):
        code+=b"\xc7\x41"+bytes([j*4])+struct.pack("<I",value)
    code+=b"\x31\xc0\xc2\x04\x00";k[0x4200:0x4200+len(code)]=code
    vm.mem_write(base,bytes(k))
    assert call(RAM,0,base+0x4204,0)==0
    assert call(RAM,0,base+0x4200,0)==1
    d=L.decode_metrics(bytes(vm.mem_read(RAM,L.METRICS_BYTES)))
    assert d["memory_sample_valid"] and d["available_pages"]==2345

def test_allocator_memory_result_is_not_presentation_rate():
    values=[0]*50;values[0]=7;values[6]=1;values[9]=60;values[39:44]=[1,16384,2345,2300,1]
    row=L.decode_allocator_metrics(struct.pack("<50I",*values))
    assert row["memory_sample_valid"] and row["allocator_entries"]==7
    assert "presentation_calls_per_second" not in row
