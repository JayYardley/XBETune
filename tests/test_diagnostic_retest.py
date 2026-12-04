import pytest
from xbetune import diagnostic_retest as D,reports as R
from xbetune.runtime_graphics import checked_session
from xbetune.patch import Recipe,PatchError
from xbetune.xbe import Xbe
from tests.synth import build,TEXT

def test_parent_identity_and_journal():
    x=Xbe(build());va=TEXT+0x30
    old=x.read_va(va,1);new=bytes([old[0]^1])
    r=Recipe("test","test",va,old,new)
    session=checked_session(x,[r]);parent=session.xbe
    # Fixture sections must be preloaded for a live retest.
    if not x.section_of_va(va).flags&2:
        with pytest.raises(PatchError):D.recover_parent(x,parent,session.journal(),R.plan_hash([r]))
        return
    assert D.recover_parent(x,parent,session.journal(),R.plan_hash([r]))==[(va,new)]
    with pytest.raises(PatchError):D.recover_parent(x,parent,session.journal(),"a"*64)
    j=session.journal();j["source_sha256"]="b"*64
    with pytest.raises(PatchError):D.recover_parent(x,parent,j,R.plan_hash([r]))

def test_eligibility():
    s={"phase":"exhausted","hardware_confirmed":True,"hardware":{"environment":"original_xbox"},
       "source_sha256":"b"*64,"history":[{"key":"baseline","outcome":"works","sha256":"b"*64},{"key":"plan:"+"a"*64,"outcome":"black_screen"}]}
    assert D.eligible(s)
    assert not D.eligible({**s,"phase":"test"})
    assert not D.eligible({**s,"history":s["history"][1:]})

    assert not D.eligible({**s,"source_sha256":"c"*64})

def test_diagnostic_media_reuses_confirmed_baseline_policy(tmp_path,monkeypatch):
    from tests.test_media_dependencies import sample
    from xbetune.media_dependencies import DependencyError
    original=tmp_path/"original";original.mkdir()
    raw=sample(b"systemdata\\\\bump_light.tga")
    (original/"default.xbe").write_bytes(raw)
    (original/"asset.dat").write_bytes(b"asset")
    x=Xbe(raw)
    retest=D.Retest.__new__(D.Retest)
    retest.s={"source":str(original),"source_sha256":x.sha256(),"hardware_confirmed":True,
              "history":[{"key":"baseline","outcome":"works","sha256":x.sha256()}]}
    retest.packer=retest.converter=""
    retest.root=tmp_path/"diagnostic";retest.root.mkdir()
    retest.out=retest.root/"default.xbe"
    patched=bytearray(raw);patched[-1]^=1;retest.out.write_bytes(patched)
    retest.meta={"source_sha256":x.sha256(),"patched_sha256":D.A.digest(retest.out)}
    monkeypatch.setattr(retest,"verify_local",lambda:None)
    game=retest.prepare(reviewed=True)
    assert (game/"asset.dat").read_bytes()==b"asset"
    assert "1 unresolved static path" in retest.media_note
    assert retest.prepare(reviewed=True)==game
    (game/"asset.dat").unlink()
    with pytest.raises(DependencyError,match="inventory"):retest.prepare(reviewed=True)
    import shutil
    shutil.rmtree(game)
    retest.s["history"][0]["sha256"]="a"*64
    with pytest.raises(DependencyError,match="bump_light"):retest.prepare(reviewed=True)
    assert not game.exists()
