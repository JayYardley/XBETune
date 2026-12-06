import hashlib,json,struct
import pytest
from xbetune import offline_retest as O
from xbetune.offline_trace import MAGIC,checksum
from xbetune.patch import PatchError

def fixture(tmp):
    def sha(b):return hashlib.sha256(b).hexdigest()
    p=tmp/"test-parent";p.mkdir()
    data=b"XBEH"+bytes(512);p.joinpath("default.xbe").write_bytes(data)
    key="b"*64;source="a"*64;parent=sha(data);diag=b"XBEH"+bytes(513)
    s={"phase":"prepare","source_sha256":source,"hardware_confirmed":True,"hardware":{"ram_mb":64},
       "history":[{"key":"plan:"+key,"sha256":parent,"report_id":"r","directory":p.name,"outcome":"crash"}],"reports":["r"]}
    p.joinpath("default.xbe.xbetune-lab.json").write_text(json.dumps({"source_sha256":source,"patched_sha256":parent,"plan_sha256":key}))
    q=tmp/"diag.xbe";q.write_bytes(diag)
    m=tmp/"manifest.json";m.write_text(json.dumps({"schema":"xbetune-offline-failure-manifest-v1","source_sha256":source,
        "parent_sha256":parent,"patched_sha256":sha(diag),"variant":8,"site_kinds":["pool_failure"]}))
    raw=struct.pack("<15I",MAGIC,8,0,0,1,1,1,0,16440,4,25165824,23340,25142360,2379,0)
    log=tmp/"trace.bin";log.write_bytes(raw+struct.pack("<I",checksum(raw)))
    return s,q,m,log

def test_local_retest_import_and_stale_hardware_rejection(tmp_path):
    s,q,m,log=fixture(tmp_path)
    result=O.import_retest(tmp_path,s,q,m,log,outcome="crash")
    assert result["associated_local_files"] and not result["running_image_verified"]
    assert O.selection_hint(tmp_path,s)["code"]=="offline_pool_pressure"
    s["hardware"]["ram_mb"]=128
    assert O.selection_hint(tmp_path,s) is None

def test_wrong_executable_variant_and_outcome_rejected(tmp_path):
    s,q,m,log=fixture(tmp_path)
    with pytest.raises(PatchError,match="same failed"):O.import_retest(tmp_path,s,q,m,log,outcome="freeze")
    raw=log.read_bytes();log.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
    with pytest.raises(PatchError,match="consistent"):O.import_retest(tmp_path,s,q,m,log,outcome="crash")
    log.write_bytes(raw);q.write_bytes(b"XBEH")
    with pytest.raises(PatchError,match="executable identity"):O.import_retest(tmp_path,s,q,m,log,outcome="crash")
