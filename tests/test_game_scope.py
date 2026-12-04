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

def test_loose_launcher_continues_patching(tmp_path,monkeypatch):
    root=tmp_path/"original";root.mkdir();p=root/"default.xbe";p.write_bytes(launcher())
    known_fixture(p,monkeypatch)
    folder,s=P.create(tmp_path/"sessions",p,HW);reports=tmp_path/"reports"
    P.report(folder,s,reports,"works")
    s,_=P.advance(folder,s,reports,str(tmp_path/"kb.json"))
    assert s["phase"]=="test" and s["executable_scope"]["missing_count"]>=1
    assert (folder/"executable-scope.json").is_file()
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
    from xbetune import multi_game as M
    from xbetune import hd_catalog as hd
    def choose(x,s,out,*args):
        if x.path.endswith("default.xbe"):return hd.export(hd.identify(bytes(x.data),hd.load_catalog()),"11",out)
        return None
    monkeypatch.setattr(M,"choose",choose)
    s,_=P.advance(folder,s,reports,str(tmp_path/"kb.json"))
    assert s["phase"]=="test" and s["multi_summary"]=={"found":3,"patched":1,"missing":0}
    output,manifest=P.current_manifest(folder,s)
    assert output.read_bytes()!=p.read_bytes() and len(manifest["members"])==3
    from xbetune import patch_config as C
    assert C.verify(output.parent,manifest["configuration"],manifest["members"])
    assert (output.parent/"demos"/"extra.xbe").read_bytes()==build()
    P.report(folder,s,reports,"works")
    assert s["phase"]=="complete" and s["multi_result"]["outcome"]=="works"
    assert len(s["history"])==1

def test_single_game_has_no_multi_scope_gate(tmp_path):
    p=tmp_path/"default.xbe";p.write_bytes(build())
    assert not S.scope(Xbe.load(str(p)),None)["block_reason"]
    assert not S.scope(Xbe.load(str(p)),tmp_path)["block_reason"]

def test_missing_xbe_is_advisory(tmp_path):
    from xbetune.media_dependencies import check
    (tmp_path/"default.xbe").write_bytes(launcher())
    (tmp_path/"asset.dat").write_bytes(b"asset")
    assert check(tmp_path)["ready"]

def test_failed_combination_isolates_each_patch_and_persists(tmp_path,monkeypatch):
    from xbetune import multi_game as M,hd_catalog as hd,executable_state as E
    import json
    root=tmp_path/"original";root.mkdir()
    p=root/"default.xbe";p.write_bytes(launcher())
    other=root/"engine.xbe";other.write_bytes(launcher())
    known_fixture(p,monkeypatch)
    monkeypatch.setattr(M,"choose",lambda x,s,out,*args:hd.export(hd.identify(bytes(x.data),hd.load_catalog()),"11",out))
    folder,s=P.create(tmp_path/"sessions",root,HW);reports=tmp_path/"reports";kb=str(tmp_path/"kb.json")
    P.report(folder,s,reports,"works")
    s,_=P.advance(folder,s,reports,kb)
    _,combined=P.current_manifest(folder,s)
    assert len({v["target_id"] for v in combined["members"]})==2
    P.report(folder,s,reports,"black_screen")
    assert s["phase"]=="prepare" and len(s["multi_isolation"]["pending"])==2
    observed=[]
    for outcome in ("works","black_screen"):
        s,_=P.advance(folder,P.load(folder),reports,kb)
        _,m=P.current_manifest(folder,s)
        changes=[v for v in m["members"] if v["status"]=="patched"]
        assert len(changes)==1 and changes[0]["target_id"]==m["isolated_target"]
        assert len([v for v in m["members"] if v.get("configuration")])==1
        observed.append(m["isolated_target"])
        P.report(folder,s,reports,outcome)
    assert len(set(observed))==2 and s["phase"]=="exhausted"
    assert len(s["multi_isolation_history"]["completed"])==2
    for row in combined["members"]:
        record=json.loads(E.file(folder,row["target_id"]).read_text())
        assert len(record["candidates"])==1
        assert len(record["observations"])==3
        assert sum(o["scope"]=="isolated_change_game_observation" for o in record["observations"])==1
        assert all(o["individual_compatibility"]=="unverified" for o in record["observations"])
    assert p.read_bytes()==other.read_bytes()==launcher()


def test_renamed_loose_launcher_does_not_hide_default_reference(tmp_path):
    raw=bytearray(build())
    path=b'D:\\DEFAULT.XBE\x00'
    raw[0x2200:0x2200+len(path)]=path
    p=tmp_path/'renamed.xbe';p.write_bytes(raw)
    scope=S.scope(Xbe.load(str(p)),None)
    assert 'D:\\DEFAULT.XBE' in scope['missing_targets']
