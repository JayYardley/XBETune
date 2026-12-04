import configparser
import pytest
from xbetune import patch_config as C

def row(path, source="a"*64, patched="b"*64, ids=None):
    return C.single_row(path, {"source_sha256":source,"patched_sha256":patched,
                              "patch_ids":ids or ["resolution", "memory"],"stage":"test"})

def test_path_hash_and_patch_isolation(tmp_path):
    rows=[row("default.xbe"),row("demos/default.xbe"),row("engine.xbe","c"*64)]
    d=C.write(tmp_path,rows)
    p=configparser.ConfigParser(interpolation=None)
    p.read_string(C.verify(tmp_path,d,rows).decode("ascii"))
    assert len(p.sections())==16
    assert p["xbetune"]["runtime_reader"]=="false"
    assert C.section("DEFAULT.XBE","a"*64)==C.section("default.xbe","a"*64)
    assert C.section("default.xbe","c"*64)!=C.section("default.xbe","a"*64)
    assert C.patch_section("default.xbe","a"*64,"b"*64,"resolution") in p
    assert C.patch_section("demos/default.xbe","a"*64,"b"*64,"resolution") in p

def test_collision_original_preserved_and_tampering_refused(tmp_path):
    original=tmp_path/"original";original.mkdir()
    (original/"XBETUNE.INI").write_text("original")
    output=tmp_path/"test";output.mkdir()
    rows=[row("engine.xbe")]
    d=C.write(output,rows,original)
    assert d["name"]=="xbetune-1.ini"
    copied=tmp_path/"copied";copied.mkdir()
    (copied/"XBETUNE.INI").write_text("original")
    C.copy(output,copied,d)
    assert (original/"XBETUNE.INI").read_text()=="original"
    assert not (original/d["name"]).exists()
    with pytest.raises(C.ConfigError):C.copy(output,copied,d)
    (output/d["name"]).write_text("modified")
    with pytest.raises(C.ConfigError):C.verify(output,d,rows)

def test_unchanged_has_no_patch_sections_and_no_fallback(tmp_path):
    rows=[row("default.xbe"),{"path":"engine.xbe","source_sha256":"c"*64,
           "patched_sha256":"c"*64,"status":"unchanged"}]
    d=C.write(tmp_path,rows)
    p=configparser.ConfigParser();p.read_string(C.verify(tmp_path,d,rows).decode("ascii"))
    assert p[C.section("engine.xbe","c"*64)]["status"]=="unchanged"
    assert len(p.sections())==7
    with pytest.raises(C.ConfigError):C.render([row("../default.xbe")])
    with pytest.raises(C.ConfigError):C.render([row("default.xbe"),row("DEFAULT.XBE")])
    with pytest.raises(C.ConfigError):C.verify(tmp_path,d,[row("other.xbe")])


def test_legacy_configuration_verification(tmp_path):
    import hashlib
    rows=[row("default.xbe")]
    data=C.render(rows)
    (tmp_path/"xbetune.ini").write_bytes(data)
    assert C.verify(tmp_path,{"name":"xbetune.ini","sha256":hashlib.sha256(data).hexdigest()},rows)==data
