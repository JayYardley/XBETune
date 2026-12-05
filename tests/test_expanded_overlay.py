import pytest
from xbetune import expanded_overlay as E,compact_overlay as C
from xbetune.patch import PatchError
from xbetune.xbe import Xbe
from tests.test_xploder_adapter import fixture,fake
from tests.test_shared_diagnostics import input_fixture,analysis
from types import SimpleNamespace as NS

def test_expanded_overlay_exact_parent_and_rollback(tmp_path,monkeypatch):
    import json
    raw=input_fixture();p=tmp_path/"source.xbe";p.write_bytes(raw)
    x=Xbe(raw);helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    monkeypatch.setattr(E,"Analyzer",lambda y,**kw:NS(run=lambda:analysis(y)))
    base,j,placement,recs,budget=E.prepare(p,x,analysis(x),width=640,height=480,mode="basic",heartbeat=True,helper=helper,runner=fake)
    assert len(base.data)==len(raw)+32768 and p.read_bytes()==raw
    assert budget["clear_calls_per_present"]==2
    (tmp_path/E.PARENT_NAME).write_bytes(base.data)
    (tmp_path/E.JOURNAL_NAME).write_text(json.dumps(j))
    assert E.load_parent(tmp_path,x,base.sha256()).sha256()==base.sha256()
    with pytest.raises(PatchError):E.load_parent(tmp_path,x,"a"*64)
    with pytest.raises(PatchError):E.load_parent(tmp_path,base,base.sha256())

def test_hardware_overrides_are_scoped_to_original_ini():
    from xbetune.hardware_config import scoped_values,stock,section_for
    path="bin/game.xbe";src="a"*64
    key=section_for(path,src,"xbetune-2.ini")
    d={"name":"xbetune-2.ini","hardware_defaults":stock(),"hardware_overrides":{key:{**stock(),"ram_mb":128}}}
    assert scoped_values(d,path,src,{})["ram_mb"]==128
    assert scoped_values(d,"default.xbe",src,{})["ram_mb"]==64
    assert scoped_values(d,path,"b"*64,{})["ram_mb"]==64
