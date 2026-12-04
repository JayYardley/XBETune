import struct
import pytest
from xbetune import direct_composite_geometry as G
from xbetune.patch import PatchError

@pytest.mark.parametrize("source",G.SOURCE)
@pytest.mark.parametrize("fmt",G.LINEAR)
@pytest.mark.parametrize("aspect,rect",[("4:3",[160,0,1120,720]),("16:9",[0,0,1280,720])])
def test_geometry_for_sd_without_existing_hd_path(source,fmt,aspect,rect):
    data,m=G.geometry(source,fmt,aspect)
    v=list(struct.iter_unpack("<6f",data));l,t,r,b=rect
    assert len(data)==96 and len(v)==4
    assert [p[:2] for p in v]==[(l-.5,t-.5),(r-.5,t-.5),(l-.5,b-.5),(r-.5,b-.5)]
    assert [p[4:] for p in v]==[(0.,0.),(source[0],0.),(0.,source[1]),tuple(source)]
    assert all(p[2:4]==(0.,1.) for p in v)
    assert m["content_rect"]==rect and m["border_clear_required"]==(aspect=="4:3")
    assert m["aspect_requires_independent_evidence"] and not m["draw_authorized"]
    assert m["fvf"]==0x104 and m["primitive"]==6 and m["vertex_stride"]==24
    assert G.geometry(source,fmt,aspect,half_pixel=False)[1]["half_pixel_offset"]==0.

def test_aspect_not_inferred_from_pixel_dimensions():
    assert [v["aspect"] for v in G.hypotheses((720,480),0x12)]==["4:3","16:9"]
    for source,fmt,aspect in [((720,480),0x12,None),((640,480),6,"4:3"),((1280,720),0x12,"16:9")]:
        with pytest.raises(PatchError):G.geometry(source,fmt,aspect)
