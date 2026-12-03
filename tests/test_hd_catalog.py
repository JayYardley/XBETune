import pytest
from xbetune import hd_catalog as h
from tests.synth import build
def test_bundled_catalog():
    games=h.load_catalog()
    assert len(games)==13
    assert len({g["id"] for g in games})==13
    assert h.AUTHOR=="mulzoffh"
    assert (h.ROOT/"CREDITS.txt").is_file()
def test_roundtrip_and_verified_growth(tmp_path):
    base=bytes(build());out=bytearray(base+bytes(16));out[-4:]=b"ABCD"
    g={"format":2,"id":"fixture","name":"Fixture","md5":h.md5(base),"size":len(base),
       "options":[{"id":"hd"}],"sizes":[len(out)],"groups":[{"needs":[0],"runs":[[len(out)-4,"00000000","41424344"]]}],
       "combos":{"0":h.md5(base),"1":h.md5(out)},"known_builds":{}}
    h.validate(g)
    match=h.identify(base,[g]);assert match.key=="0"
    assert h.build(g,match.original,"1")==out
    match=h.identify(bytes(out),[g]);assert match.key=="1" and match.original==base
    assert h.build(g,match.original,"0")==base
    p=tmp_path/"test.xbe";meta=h.export(match,"1",p)
    assert meta["author"]=="mulzoffh" and p.read_bytes()==out
    with pytest.raises(FileExistsError):h.export(match,"1",p)
    assert h.identify(base+b"unknown",[g]) is None
    g["combos"]["1"]="0"*32
    with pytest.raises(h.CatalogError,match="MD5"):h.build(g,base,"1")
