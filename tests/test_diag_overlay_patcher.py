import pytest
from xbetune import diag_overlay_patcher as D
from xbetune.patch import PatchError,Recipe
from xbetune.runtime_graphics import checked_session
from tests.synth import build,RDATA

def test_clean_copy_and_no_original_match(tmp_path):
    p=tmp_path/"custom.xbe";p.write_bytes(build())
    x,s,i=D.prepare(p,"none")
    assert s is None and i["status"]=="clean_copy"
    out=tmp_path/"copy.xbe";D.export(p,out,x,s,i)
    assert out.read_bytes()==p.read_bytes()
    with pytest.raises(PatchError):D.export(p,p,x,s,i)
    with pytest.raises(PatchError):D.export(p,out,x,s,i)

def test_unsupported_returns_no_patch(tmp_path):
    p=tmp_path/"original.xbe";p.write_bytes(build())
    x,s,i=D.prepare(p,"advanced")
    assert i["status"]=="blocked" and i["blockers"] and s is None
    with pytest.raises(PatchError):D.export(p,tmp_path/"bad.xbe",x,s,i,reviewed=True)
    assert not (tmp_path/"bad.xbe").exists()

def test_standalone_journal_restores_modified_input(tmp_path):
    data=bytearray(build());data[-4:]=b"MOD!"
    p=tmp_path/"already-modified.xbe";p.write_bytes(data)
    x=D.read_xbe(p);va=RDATA+0x200;old=x.read_va(va,4);new=b"ABCD"
    session=checked_session(x,[Recipe("test","Synthetic overlay change",va,old,new)])
    info=D.header_review(x,"basic");info["status"]="ready_for_review"
    out=tmp_path/"overlay.xbe"
    with pytest.raises(PatchError):D.export(p,out,x,session,info)
    D.export(p,out,x,session,info,reviewed=True)
    restored=tmp_path/"restored.xbe";D.restore(out,restored)
    assert restored.read_bytes()==bytes(data) and p.read_bytes()==bytes(data)
    with pytest.raises(FileExistsError):D.restore(out,restored)
    raw=bytearray(out.read_bytes());raw[-1]^=1;out.write_bytes(raw)
    with pytest.raises(PatchError):D.restore(out,tmp_path/"tampered.xbe")
