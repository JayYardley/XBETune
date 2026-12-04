import struct
from pathlib import Path
from xbetune import auto_pipeline as P,game_scope as S,game_coverage as G
from xbetune.xbe import Xbe
from tests.synth import build
from tests.test_auto_pipeline import HW,known_fixture

def launcher():
    raw=bytearray(build())
    text=b"CD:\\engine.xbe\0"
    raw[0x2200:0x2200+len(text)]=text
    raw[0x1100:0x110a]=b"\x68"+struct.pack("<I",0x12201)+b"\xe8\x00\x00\x00\x00"
    return bytes(raw)

def test_suffix_pointer_recovery():
    refs=G.executable_references(Xbe(launcher()))
    assert any(r.text=="D:\\engine.xbe" and r.possible_callsite_va for r in refs)
    assert not any(r.text=="CD:\\engine.xbe" for r in refs)

def test_loose_launcher_stops_before_patching(tmp_path,monkeypatch):
    root=tmp_path/"original";root.mkdir();p=root/"default.xbe";p.write_bytes(launcher())
    known_fixture(p,monkeypatch)
    folder,s=P.create(tmp_path/"sessions",p,HW);reports=tmp_path/"reports"
    P.report(folder,s,reports,"works")
    s,_=P.advance(folder,s,reports,str(tmp_path/"kb.json"))
    assert s["phase"]=="blocked" and "complete original game" in s["message"]
    assert not list(folder.glob("test-*")) and (folder/"executable-scope.json").is_file()
    assert len(s["history"])==1 and p.read_bytes()==launcher()

def test_complete_media_includes_nested_and_unlinked_xbes(tmp_path,monkeypatch):
    root=tmp_path/"original";root.mkdir();p=root/"default.xbe";p.write_bytes(launcher())
    (root/"engine.xbe").write_bytes(build());(root/"demos").mkdir()
    (root/"demos"/"extra.xbe").write_bytes(build())
    known_fixture(p,monkeypatch)
    info=S.scope(Xbe.load(str(p)),root)
    assert info["multi_executable"] and len(info["members"])==3
    assert any(r["target"]=="engine.xbe" for r in info["members"][0]["references"])
    folder,s=P.create(tmp_path/"sessions",root,HW);reports=tmp_path/"reports"
    P.report(folder,s,reports,"works")
    s,_=P.advance(folder,s,reports,str(tmp_path/"kb.json"))
    assert s["phase"]=="blocked" and s["executable_scope"]["member_count"]==3
    assert not list(folder.glob("test-*"))

def test_single_game_has_no_multi_scope_gate(tmp_path):
    p=tmp_path/"default.xbe";p.write_bytes(build())
    assert not S.scope(Xbe.load(str(p)),None)["block_reason"]
    assert not S.scope(Xbe.load(str(p)),tmp_path)["block_reason"]
