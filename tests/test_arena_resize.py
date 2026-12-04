import json,struct
import pytest
from xbetune import arena_resize as R,arena_multi,stage_probe,heap_reduction as H
from xbetune.analysis import Analyzer
from xbetune.xbe import Xbe
from xbetune.runtime_graphics import checked_session
from xbetune.patch import PatchError,rollback_from_journal
from tests.test_arena_multi import two_writers
from tests.test_heap_reduction import evidence
from tests.synth import TEXT,DATA

def fixture(tmp_path):
    x,res=two_writers()
    a,pairs=arena_multi.groups(x,res)[0]
    ins=res.disasm_function(a.call)
    i=next(i for i,v in enumerate(ins) if v[0]==a.call)
    raw=bytearray(x.data)
    for va in (ins[i-1][0]+1,ins[i+3][0]+2):
        struct.pack_into("<I",raw,x.va_to_off(va),32*H.MIB)
    x=Xbe(bytes(raw));res=Analyzer(x,symbols=False).run()
    a,pairs=arena_multi.groups(x,res)[0]
    call,cave,storage=pairs[0][0],TEXT+0xd00,DATA+0xe00
    _,_,_,info=arena_multi.layout(x,res,call,cave,storage)
    s=checked_session(x,arena_multi.recipes(x,res,call,cave,storage))
    out=tmp_path/"diagnostic.xbe";out.write_bytes(s.xbe.data)
    d=stage_probe.descriptor(x,s.xbe,out,call,cave,storage,"arena_multi",pair_info=info)
    path=tmp_path/"diagnostic.xbe.xbetune-probe.json";path.write_text(json.dumps(d))
    samples=evidence()
    for sample in samples.values():sample["patched_sha256"]=s.xbe.sha256()
    return x,res,path,samples,a

def test_export_isolated_reduction_and_rollback(tmp_path):
    x,res,path,samples,a=fixture(tmp_path)
    out=tmp_path/"reduced.xbe"
    result=R.export(x,res,path,samples,out,reviewed=True,attested=True)
    assert result["nominal_reduction_bytes"]==4*H.MIB
    patched=Xbe.load(str(out));ar,limited=R.arena_capacity.scan(patched,Analyzer(patched,symbols=False).run())
    assert not limited and any(v.call==a.call and v.capacity==28*H.MIB for v in ar)
    manifest=json.loads((tmp_path/"reduced.xbe.xbetune-lab.json").read_text())
    assert manifest["stage"]=="arena-reduction-only" and manifest["target_resolution"]==[] and manifest["quality"]=="UNVERIFIED"
    assert len(manifest["patch_ids"])==2
    assert open(rollback_from_journal(str(out)),"rb").read()==bytes(x.data)
    with pytest.raises(PatchError,match="already exists"):R.export(x,res,path,samples,out,reviewed=True,attested=True)

def test_refuses_missing_review_faults_and_partial_scan(tmp_path,monkeypatch):
    x,res,path,samples,a=fixture(tmp_path)
    out=tmp_path/"refused.xbe"
    with pytest.raises(PatchError,match="Expert review"):R.export(x,res,path,samples,out,attested=True)
    samples[H.STAGES[-1]]["fault_flags"]=1
    with pytest.raises(ValueError):R.export(x,res,path,samples,out,reviewed=True,attested=True)
    samples[H.STAGES[-1]]["fault_flags"]=0
    original=R.arena_capacity.scan
    monkeypatch.setattr(R.arena_capacity,"scan",lambda *args:(original(*args)[0],True))
    with pytest.raises(PatchError,match="incomplete"):R.export(x,res,path,samples,out,reviewed=True,attested=True)
    assert not out.exists()


def test_smaller_trial_export_reproduces_and_keeps_original_mode(tmp_path):
    from xbetune import heap_comparison
    x,res,path,samples,a=fixture(tmp_path)
    out=tmp_path/"gentle.xbe"
    result=R.export(x,res,path,samples,out,reviewed=True,attested=True,trial_divisor=4)
    assert result["nominal_reduction_bytes"]==H.MIB
    identity=heap_comparison.identity(x,res,result["manifest"])
    assert identity["nominal_reduction_bytes"]==H.MIB
    assert json.loads((tmp_path/"gentle.xbe.xbetune-lab.json").read_text())["target_resolution"]==[]
