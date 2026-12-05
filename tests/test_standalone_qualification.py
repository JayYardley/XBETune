import json
import pytest
from xbetune import standalone_qualification as Q
from xbetune.patch import PatchError
from xbetune.auto_pipeline import digest

def fixture(folder):
    controls=[]
    for i,name in enumerate((Q.PARENT_NAME,"hook-only-01.xbe","hook-only-02.xbe")):
        p=folder/name;p.write_bytes(bytes([i])*32)
        controls.append({"file":name,"kind":"storage" if not i else "presentation_hook_no_drawing","sha256":digest(p),"outcome":"pending"})
    pending=folder/".pending";pending.mkdir()
    files={}
    for suffix in Q.SUFFIXES:
        p=pending/(Q.FINAL+suffix);p.write_bytes(("synthetic"+suffix).encode());files[suffix]=digest(p)
    m={"schema":Q.SCHEMA,"source_sha256":"a"*64,"final_sha256":files[""],"controls":controls,"final_files":files,"status":"awaiting_control","next_file":Q.PARENT_NAME}
    (folder/Q.MANIFEST).write_text(json.dumps(m))

def test_sequence_and_resume(tmp_path):
    fixture(tmp_path)
    assert Q.current(tmp_path)["next_file"]==Q.PARENT_NAME
    assert Q.record(tmp_path,"works")["next_file"]=="hook-only-01.xbe"
    assert not (tmp_path/Q.FINAL).exists()
    assert Q.record(tmp_path,"works")["next_file"]=="hook-only-02.xbe"
    assert not (tmp_path/Q.FINAL).exists()
    data=Q.record(tmp_path,"works")
    assert data["status"]=="overlay_ready" and digest(tmp_path/Q.FINAL)==data["final_sha256"]
    with pytest.raises(PatchError):Q.record(tmp_path,"works")

def test_failure_and_changed_file_block_final(tmp_path):
    fixture(tmp_path)
    assert Q.record(tmp_path,"works")["status"]=="awaiting_control"
    p=tmp_path/"hook-only-01.xbe";raw=p.read_bytes();p.write_bytes(b"bad")
    with pytest.raises(PatchError,match="changed"):Q.record(tmp_path,"works")
    p.write_bytes(raw)
    assert Q.record(tmp_path,"failed")["status"]=="control_failed"
    assert not (tmp_path/Q.FINAL).exists()
