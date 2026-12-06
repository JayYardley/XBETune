import struct
from xbetune.native_runtime_probe import arena_decode,surface_decode,HEADER,ROW

def test_single_writer_highwater():
    s={"stores":[[0x12000,0x11000]],"capacity_bytes":0x400000,"allocation_call_va":0x10000}
    v=arena_decode(struct.pack("<6I",0,0,5,0x100000,0x20000,5),s)
    assert v["peak_observed_bytes"]==0x100000 and v["observed_writers"]==1

def test_surface_graph_correlates_without_exporting_pointers():
    rows=[[0x11000,0,"D3DDevice_CreateImageSurface"],[0x12000,0,"D3DDevice_SetRenderTarget"],[0x13000,0,"D3DSurface_GetDesc"]]
    p=0x40000
    raw=struct.pack("<3I",0,0,3)+b"".join(struct.pack("<12I",*v) for v in [
        (1,1,p,0,640,480,6,0,0,0,0,0),(2,1,p,0,0,0,0,0,0,0,0,0),(3,1,p,0,640,480,6,1228800,0,0,0,0)])
    v=surface_decode(raw,rows)
    assert v["render_targets"][0]["creation_call_va"]==0x11000
    assert v["render_targets"][0]["ownership_verified"] is False
    assert "pointer" not in v["surface_sites"][0]

def test_zero_stack_register_adapter_preserves_arguments_and_stack():
    from xbetune.native_runtime_probe import surface_blob
    va,target=0x20000,0x30000
    data=surface_blob(va,target,0x40000,0x4000c,"D3DDevice_SetRenderTarget_0__LTCG_ecx1_eax2")
    assert data[:3]==b"\x50\x51\xe8"
    assert va+7+struct.unpack_from("<i",data,3)[0]==target
    assert data.endswith(b"\x61\x9d\x8d\x64\x24\x08\xc3")
def test_bump_increment_encodings():
    from xbetune.arena_capacity import bump_increment
    assert bump_increment(b"\x05\x20\x00\x00\x00")==32
    assert bump_increment(b"\x81\xc0\x20\x00\x00\x00")==32
    assert bump_increment(b"\x83\xc0\x20")==32
    assert bump_increment(b"\x83\xc0\xff") is None

def test_texture_backed_surface_chain():
    rows=[[0x11000,0,"D3DDevice_CreateTexture"],[0x12000,0,"D3DTexture_GetSurfaceLevel2"],
          [0x13000,0,"D3DDevice_SetRenderTargetFast"],[0x14000,0,"D3DSurface_GetDesc"]]
    tex,surf=0x40000,0x50000
    raw=struct.pack("<3I",0,0,4)+b"".join(struct.pack("<12I",*v) for v in [
        (1,1,tex,1,1280,960,6,0,0,0,2,0),(2,1,surf,tex,0,0,0,0,0,0,1,0),
        (3,1,surf,0,0,0,0,0,0,0,0,0),(4,1,surf,0,640,480,6,1228800,0,0,0,0)])
    v=surface_decode(raw,rows)
    assert v["render_targets"][0]["texture_backed"] is True
    assert v["render_targets"][0]["mip_level"]==1
    assert v["render_targets"][0]["ownership_verified"] is False

def test_variable_increment_is_observation_only():
    from xbetune.arena_capacity import dynamic_increment,bump_increment
    assert dynamic_increment(b"\x01\xc8")=="ecx"
    assert dynamic_increment(b"\x03\xc2")=="edx"
    assert dynamic_increment(b"\x01\xe0") is None
    assert bump_increment(b"\x01\xc8") is None
def test_duplicate_completion_stamp_refused():
    import pytest
    from xbetune.xbdm_reader import DebugError
    rows=[[1,0,"D3DDevice_SetRenderTarget"],[2,0,"D3DDevice_SetViewport"]]
    raw=struct.pack("<3I",0,0,2)+struct.pack("<12I",1,1,*([0]*10))*2
    with pytest.raises(DebugError):surface_decode(raw,rows)
