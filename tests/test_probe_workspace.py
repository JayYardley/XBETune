import pytest
from xbetune import probe_workspace as P,recovery_workspace as R
from xbetune.patch import PatchError
from xbetune.xbe import Xbe
from tests.test_xploder_adapter import fixture,fake
from types import SimpleNamespace

def test_expanded_probe_workspace_exact_replay(tmp_path):
    x=Xbe(fixture());res=SimpleNamespace(xbe=x)
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    parent,ar,code,data=P.create(x,res,tmp_path,"arena",512,64,helper=helper,runner=fake)
    assert ar.xbe.sha256()==parent.sha256()
    assert len(parent.data)==len(x.data)+32768
    assert parent.read_va(code,512)==bytes(512) and parent.read_va(data,64)==bytes(64)
    assert P.load(x,res,tmp_path,"arena")[0].sha256()==parent.sha256()
    (tmp_path/"arena-workspace.xbe.xbetune-patch.json").unlink()
    with pytest.raises(PatchError):P.load(x,res,tmp_path,"arena")

def test_recognized_arena_not_discarded_for_missing_caves(tmp_path,monkeypatch):
    from tests.test_arena_resize import fixture as arena_fixture
    x,res,_,_,a=arena_fixture(tmp_path)
    monkeypatch.setattr(R.arena_multi,"suggestions",lambda *args,**kw:[])
    assert R.ranked_arena_choices(x,res,64)==[]
    choices=R.ranked_arena_choices(x,res,64,include_expanded=True)
    assert len(choices)==1 and choices[0][3:]==(None,None)
