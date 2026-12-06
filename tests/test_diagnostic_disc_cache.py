import struct
import pytest
from xbetune import diagnostic_disc_cache as D

def image(tmp_path):
    p=tmp_path/"test.iso";data=bytearray(40*D.SECTOR)
    h=32*D.SECTOR;data[h:h+20]=D.MAGIC
    data[h+D.SECTOR-20:h+D.SECTOR]=D.MAGIC
    struct.pack_into("<II",data,h+20,33,64)
    off=33*D.SECTOR
    struct.pack_into("<HHIIBB",data,off,0,8,34,4,0,11)
    data[off+14:off+25]=b"default.xbe"
    struct.pack_into("<HHIIBB",data,off+32,0,0,35,5,0,5)
    data[off+46:off+51]=b"asset"
    data[34*D.SECTOR:34*D.SECTOR+4]=b"old!"
    data[35*D.SECTOR:35*D.SECTOR+5]=b"asset"
    p.write_bytes(data)
    return p

def test_swap_only_changes_xbe_extent(tmp_path,monkeypatch):
    p=image(tmp_path);before=p.read_bytes()
    x=tmp_path/"candidate.xbe";x.write_bytes(b"new!")
    old=tmp_path/"old.xbe";old.write_bytes(b"old!")
    def readback(disc,packer,expected):
        import hashlib
        off,n=D.extent(disc)
        assert hashlib.sha256(disc.read_bytes()[off:off+n]).hexdigest()==expected
    monkeypatch.setattr(D,"readback",readback)
    D.swap(p,"packer",x,D.digest(old),D.digest(x),lambda:False)
    pos=34*D.SECTOR
    assert p.read_bytes()==before[:pos]+b"new!"+before[pos+4:]

def test_different_length_refused(tmp_path):
    p=image(tmp_path);before=p.read_bytes()
    x=tmp_path/"candidate.xbe";x.write_bytes(b"longer")
    with pytest.raises(ValueError):D.swap(p,"packer",x,"bad",D.digest(x),lambda:False)
    assert p.read_bytes()==before

def test_source_changes_invalidate(tmp_path):
    game=tmp_path/"game";game.mkdir()
    (game/"default.xbe").write_bytes(b"original")
    asset=game/"asset";asset.write_bytes(b"one")
    before=D.fingerprint(game)
    asset.write_bytes(b"more")
    assert before!=D.fingerprint(game)

def test_different_length_reuses_single_tail_and_preserves_assets(tmp_path,monkeypatch):
    p=image(tmp_path);before=p.read_bytes();base=len(before)
    x=tmp_path/"candidate.xbe";old=tmp_path/"old.xbe";old.write_bytes(b"old!")
    def readback(disc,packer,expected):
        import hashlib
        off,n=D.extent(disc)
        assert hashlib.sha256(disc.read_bytes()[off:off+n]).hexdigest()==expected
    monkeypatch.setattr(D,"readback",readback)
    previous=D.digest(old)
    for raw in (b"larger"*1000,b"tiny",b"another"*1000):
        x.write_bytes(raw)
        wanted=D.digest(x)
        D.swap(p,"packer",x,previous,wanted,lambda:False,base_size=base)
        assert D.extent(p)==(base,len(raw))
        after=p.read_bytes()
        entry=33*D.SECTOR+4
        assert after[:entry]==before[:entry]
        assert after[entry+8:base]==before[entry+8:base]
        assert len(after)==base+((len(raw)+D.SECTOR-1)//D.SECTOR)*D.SECTOR
        previous=wanted
