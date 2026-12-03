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
       "history":[{"key":"baseline","outcome":"works"},{"key":"plan:"+"a"*64,"outcome":"black_screen"}]}
    assert D.eligible(s)
    assert not D.eligible({**s,"phase":"test"})
    assert not D.eligible({**s,"history":s["history"][1:]})
