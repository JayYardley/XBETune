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
