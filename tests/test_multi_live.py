import hashlib,json
from pathlib import Path
import pytest
from xbetune import multi_live as L,runtime_config as R
from xbetune.xbdm_reader import DebugError

def fixture(tmp,monkeypatch):
    root=tmp/"bundle";game=root/"combined/game";game.mkdir(parents=True)
    ini=b"test ini";name="xbetune-1.ini";(game/name).write_bytes(ini)
    cfg={"name":name,"sha256":hashlib.sha256(ini).hexdigest()}
    rows=[]
    for rel,status in (("default.xbe","instrumented"),("bin/game.xbe","instrumented"),("launcher.xbe","retained")):
        orig=hashlib.sha256(("original"+rel).encode()).hexdigest()
        clean=hashlib.sha256(("clean"+rel).encode()).hexdigest()
        tid=L.E.target_id(rel,orig);exe=game/rel;exe.parent.mkdir(exist_ok=True)
        exe.write_bytes(("combined"+rel).encode() if status=="instrumented" else ("clean"+rel).encode())
        row={"path":rel,"target_id":tid,"original_sha256":orig,"clean_sha256":clean,"status":status,
             "controls":{"combined":L.A.digest(exe),"runtime-only":clean},"ledger":False}
        rows.append(row)
        if status=="retained":continue
        base=root/"targets"/tid
        for stage in ("combined","runtime-only"):
            d=base/stage;d.mkdir(parents=True);x=d/rel;x.parent.mkdir(parents=True,exist_ok=True)
            x.write_bytes(exe.read_bytes() if stage=="combined" else ("clean"+rel).encode())
        d=base/"combined";(d/name).write_bytes(ini)
        (d/"runtime-probe.json").write_text(json.dumps({"source_sha256":clean,"patched_sha256":L.A.digest(exe),
              "configuration":R.descriptor(rel,clean,"hardware-profile",name),"ini_sha256":cfg["sha256"]}))
    (root/"multi-diagnostics.json").write_text(json.dumps({"schema":"xbetune-multi-diagnostics-v1",
         "parent_bundle_sha256":"a"*64,"configuration":cfg,"members":rows,
         "controls":[{"control":"combined","status":"ready"}]}))
    monkeypatch.setattr(L,"load",lambda p:(json.loads(p.read_text()),[],48))
    monkeypatch.setattr(L,"capture",lambda p,m:{"observed_runtime":{"state":"complete"}})
    return root,ini,rows

class Monitor:
    def __init__(self,path,ini):self.path=path;self.ini=ini;self.reads=[]
    def running_image(self):return self.path
    def read_xbetune_ini(self,path,**kw):self.reads.append(path);return self.ini

def test_follow_exact_paths_and_store_separate_members(tmp_path,monkeypatch):
    root,ini,rows=fixture(tmp_path,monkeypatch)
    s=L.Session(root,r"E:\Games\Test",reviewed=True)
    m=Monitor(r"E:\Games\Test\default.xbe",ini)
    a=s.tick(m);assert a["target_id"]==rows[0]["target_id"] and a["switched"]
    assert not a["guest_connected_verified"]
    m.path=r"E:\Games\Test\bin\game.xbe"
    b=s.tick(m);assert b["target_id"]==rows[1]["target_id"] and b["switched"]
    assert a["patched_sha256"]!=b["patched_sha256"] and a["ini_sha256"]==b["ini_sha256"]
    assert set(m.reads)=={r"E:\Games\Test\xbetune-1.ini"}
    assert len(list(s.run_dir.glob("*/*.json")))==2
    m.path=r"E:\Games\Test\launcher.xbe";assert s.tick(m)["status"]=="retained"
    m.path=r"E:\Games\Other\bin\game.xbe";assert s.tick(m)["status"]=="unknown_executable"
    assert len(list(s.run_dir.glob("*/*.json")))==2
    m.path=r"E:\Games\Test\default.xbe";m.ini=b"wrong revision"
    with pytest.raises(DebugError,match="INI differs"):s.tick(m)
    assert len(list(s.run_dir.glob("*/*.json")))==2

def test_changed_local_index_refused(tmp_path,monkeypatch):
    root,ini,rows=fixture(tmp_path,monkeypatch)
    s=L.Session(root,"D:\\",reviewed=True)
    (root/"multi-diagnostics.json").write_text("{}")
    with pytest.raises(DebugError,match="changed"):s.tick(Monitor("D:\\default.xbe",ini))

def test_transition_mid_capture_discards_observation(tmp_path,monkeypatch):
    root,ini,rows=fixture(tmp_path,monkeypatch)
    s=L.Session(root,"D:\\",reviewed=True)
    m=Monitor("D:\\default.xbe",ini)
    def switch(p,monitor):
        monitor.path="D:\\bin\\game.xbe"
        return {"observed_runtime":{"state":"complete"}}
    monkeypatch.setattr(L,"capture",switch)
    with pytest.raises(DebugError,match="differs"):s.tick(m)
    assert not list(s.run_dir.glob("*/*.json"))

def test_root_validation():
    assert L.root_path("D:\\")=="D:\\"
    with pytest.raises(DebugError):L.root_path("Games\\Test")
    with pytest.raises(DebugError):L.root_path("E:\\Games\\..\\Other")

def test_summary_keeps_counter_maxima_not_restart_sums():
    r={k:"fixture" for k in ("target_id","relative_xbe","original_sha256","clean_sha256","patched_sha256","ini_sha256","ini_name")}
    r["sequence"]=1
    ledger={"mode":"surface_ledger","events":3,"successful_creations":1,"failed_creations":2,
            "matched_zero_release_returns":0,"fault_flags":0,"coverage_incomplete":False,
            "observed_live_resources":1,"nominal_live_pixel_bytes":4096,"nominal_peak_pixel_bytes":4096,
            "actual_gpu_bytes_verified":False,"complete_lifetime_verified":False}
    a=L.update_summary(None,{**r,"surface_ledger":ledger})
    b=L.update_summary(a,{**r,"sequence":2,"surface_ledger":ledger})
    assert b["samples"]==2 and b["max_observed_failed_creations"]==2
    assert b["next_investigation"]=="isolate_surface_dimensions_and_format"
    assert not b["automatic_patch_authorized"]
    with pytest.raises(DebugError):L.update_summary(b,{**r,"patched_sha256":"different"})


def test_sparse_control_live_session_preserves_exact_paths(tmp_path,monkeypatch):
    root,ini,rows=fixture(tmp_path,monkeypatch)
    index=root/"multi-diagnostics.json";meta=json.loads(index.read_text())
    meta["changed_files_only"]=True;meta["controls"][0]["status"]="changed_files_ready";index.write_text(json.dumps(meta))
    s=L.Session(root,r"E:\Games\Test",reviewed=True)
    result=s.tick(Monitor(r"E:\Games\Test\default.xbe",ini));assert result["target_id"]==rows[0]["target_id"]
