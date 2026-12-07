import struct
from types import SimpleNamespace as N
import pytest
from xbetune import fmv_texture_research as F

def header(w=640,h=480,frames=10,tag=b"BIKi",audio=0):
    return tag+struct.pack("<10I",1016,frames,100,frames,w,h,30,1,0,audio)

def movie(path,w=640,h=480):
    path.write_bytes(header(w,h)+bytes(1024-44))

def test_header_is_not_decoded_texture():
    r=F.parse_header(header(),1024)
    assert r["texture_estimate"]["nominal_difference_bytes"]==600*1024
    assert r["texture_estimate"]["hypothetical_32bit_texture_bytes"]==1200*1024
    assert not r["texture_estimate"]["physical_savings_verified"]
    assert not r["frame_index_validated"]
    assert r["fps_numerator"]==30

@pytest.mark.parametrize("raw,size",[(header(tag=b"KB2i"),1024),(header(w=0),1024),
    (header(frames=1000),1024),(header(audio=256),1024),(header(),100),
    (header()[:20],1024)])
def test_bad_headers(raw,size):
    with pytest.raises(ValueError):F.parse_header(raw,size)

def test_explicit_media_scan_case_and_nested(tmp_path):
    movie(tmp_path/"a.BIK")
    sub=tmp_path/"movies";sub.mkdir();movie(sub/"b.bink",1280,720)
    (sub/"bad.bik").write_bytes(b"not a movie")
    (sub/"game.xbe").write_bytes(b"untouched")
    r=F.assets(tmp_path)
    assert r["valid_header_count"]==2 and r["invalid_or_unsupported"]==1
    assert r["assets"][0]["relative_path"]=="movies/b.bink"
    assert r["maximum_single_texture_nominal_difference_bytes"]==1280*720*2
    assert not r["patch_eligible"] and F.assets(None)["status"]=="unavailable"

def test_limit_and_cancellation(tmp_path,monkeypatch):
    movie(tmp_path/"a.bik");movie(tmp_path/"b.bik")
    monkeypatch.setattr(F,"MAX_FILES",1)
    r=F.assets(tmp_path)
    assert r["truncated"] and r["valid_header_count"]==1
    assert F.assets(tmp_path,stopped=lambda:True)["cancelled"]

def test_symlink_not_followed(tmp_path):
    outside=tmp_path/"original.dat";movie(outside)
    link=tmp_path/"link.bik"
    try:link.symlink_to(outside)
    except OSError:pytest.skip("Symlink unavailable")
    r=F.assets(tmp_path)
    assert not r["assets"] and r["skipped_links_or_special"]==1

def fn(name,calls=()):
    return N(name=name,calls=calls)

def test_named_neighborhood_no_selector_proof():
    res=N(funcs={1:fn("movie",[(10,2),(11,3),(12,4),(13,5)]),
        2:fn("_BinkCopyToBuffer@28"),3:fn("D3DDevice_CreateTexture"),
        4:fn("D3DTexture_LockRect"),5:fn("D3DTexture_UnlockRect")})
    r=F.paths(res)
    assert r["leads"][0]["texture_path_lead"]
    assert not r["leads"][0]["selector_verified"]
    assert not r["patch_eligible"]
    review=F.review({"valid_header_count":1},r)
    assert review["status"]=="inspect_native_format_selector"
    assert not review["patch_eligible"]

def test_unknown_symbols_and_bounded_graph(monkeypatch):
    res=N(funcs={1:fn("unknown",[(10,2),(11,2)]),2:fn("unknown")})
    monkeypatch.setattr(F,"MAX_GRAPH_EDGES",1)
    r=F.paths(res)
    assert r["truncated"] and not r["leads"]
    assert F.review({"valid_header_count":1},r)["status"]=="locate_decoder_texture_path"
