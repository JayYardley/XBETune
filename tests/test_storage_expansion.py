import json,struct
import pytest
from xbetune import storage_expansion as E,storage_control as C,auto_pipeline as A,reports as R,report_triage
from xbetune.xbe import Xbe
from xbetune.patch import PatchError,rollback_from_journal
from tests.synth import build,DATA
from tests.test_auto_pipeline import HW

def image(executable=False):
    raw=bytearray(build())
    struct.pack_into("<I",raw,0x10c,0x5000)
    if executable:struct.pack_into("<I",raw,0x280+112,6)
    return Xbe(raw)

@pytest.mark.parametrize("executable",[False,True])
def test_expand_and_restore_exact(tmp_path,executable):
    x=image(executable);out=tmp_path/"expanded.xbe"
    y,va,e,j=E.export(x,out)
    assert e["kind"]==("code" if executable else "data")
    assert e["requested_bytes"]==4096 and e["nominal_added_page_bytes"]==4096
    assert y.read_va(va,4096)==bytes(4096) and va==DATA+0x1800
    assert E.clean(e)==e
    assert E.restore(y.data,j)==bytes(x.data)
    assert open(rollback_from_journal(str(out)),"rb").read()==bytes(x.data)
    with pytest.raises(FileExistsError):rollback_from_journal(str(out))
    with pytest.raises(PatchError):E.export(x,out)
    with pytest.raises(PatchError):E.restore(y.data,{**j,"original_raw_size":1})
    bad=bytearray(y.data);bad[-1]=1
    with pytest.raises(PatchError):E.restore(bad,j)

def test_refuse_invalid_layout():
    x=image()
    for raw in (bytes(x.data)+b"overlay",bytes(build())):
        with pytest.raises(PatchError):E.plan(Xbe(raw))
    raw=bytearray(x.data);struct.pack_into("<I",raw,0x280+112,7)
    with pytest.raises(PatchError):E.plan(Xbe(raw))
    raw=bytearray(x.data);struct.pack_into("<I",raw,0x280+112+4,DATA-4)
    with pytest.raises(PatchError):E.plan(Xbe(raw))
    with pytest.raises(PatchError):E.plan(x,65536)

def test_control_separate_from_hd_history(tmp_path):
    game=tmp_path/"original";game.mkdir();src=game/"default.xbe";src.write_bytes(image().data)
    folder,s=A.create(tmp_path/"sessions",src,HW)
    reports=tmp_path/"reports"
    A.report(folder,s,reports,"works")
    s["phase"]="exhausted";s["message"]="No supported HD patch";A.save(folder,s)
    history=list(s["history"])
    assert C.eligible(s)
    s,_=C.prepare(folder,s,reviewed=True)
    assert s["phase"]=="test" and s["current"]["key"].startswith("storage:")
    p,m=A.current_manifest(folder,s)
    assert m["target_resolution"]==[] and E.verify_output(p,m)
    r=A.report(folder,s,reports,"works")
    assert s["history"]==history and s["phase"]=="exhausted" and not C.eligible(s)
    assert r["stage"]==E.STAGE and r["target"]==[] and r["storage_expansion"]
    triage=report_triage.build(R.read_reports(reports))
    assert len(triage["storage_controls"])==1 and len(triage["investigations"])==1
    assert src.read_bytes()==bytes(image().data)

def test_control_tampered_manifest_refused(tmp_path):
    game=tmp_path/"original";game.mkdir();src=game/"default.xbe";src.write_bytes(image().data)
    folder,s=A.create(tmp_path/"sessions",src,HW)
    A.report(folder,s,tmp_path/"reports","works");s["phase"]="blocked"
    s,_=C.prepare(folder,s,reviewed=True);p,m=A.current_manifest(folder,s)
    m["storage_expansion"]["requested_bytes"]=512
    p.with_name("default.xbe.xbetune-lab.json").write_text(json.dumps(m))
    with pytest.raises(PatchError):A.report(folder,s,tmp_path/"reports","works")
