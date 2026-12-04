import hashlib,json
import pytest
from xbetune import multi_refinement as F,runtime_config as R
from xbetune import executable_state as E

def fixture(tmp,monkeypatch):
    s={"id":"test-session","hardware":{"environment":"original_xbox","ram_mb":64},"current":{"sha256":"c"*64}}
    bundle=tmp/"diagnostic-controls-test";game=bundle/"combined/game";game.mkdir(parents=True)
    ini=b"fixture";cfg={"name":"xbetune-1.ini","sha256":hashlib.sha256(ini).hexdigest()}
    (game/cfg["name"]).write_bytes(ini)
    rows=[];parents=[]
    for rel in ("default.xbe","bin/game.xbe"):
        source=hashlib.sha256(("original"+rel).encode()).hexdigest()
        clean=hashlib.sha256(("clean"+rel).encode()).hexdigest()
        tid=E.target_id(rel,source);exe=game/rel;exe.parent.mkdir(exist_ok=True);exe.write_bytes(rel.encode())
        candidate=F.A.digest(exe)
        row={"path":rel,"target_id":tid,"original_sha256":source,"clean_sha256":clean,"status":"instrumented","controls":{"combined":candidate}}
        rows.append(row);parents.append({"path":rel,"target_id":tid,"source_sha256":source,"patched_sha256":clean})
        d=bundle/"targets"/tid/"combined";d.mkdir(parents=True)
        (d/cfg["name"]).write_bytes(ini)
        (d/"runtime-probe.json").write_text(json.dumps({"source_sha256":clean,"patched_sha256":candidate,
            "configuration":R.descriptor(rel,clean,"hardware-profile",cfg["name"]),"ini_sha256":cfg["sha256"]}))
    idx=bundle/"multi-diagnostics.json";idx.write_text(json.dumps({"schema":"xbetune-multi-diagnostics-v1",
         "parent_bundle_sha256":s["current"]["sha256"],"session_id":s["id"],"hardware":s["hardware"],
         "configuration":cfg,"members":rows,"controls":[{"control":"combined","status":"ready"}]}))
    run=bundle/"observations"/("a"*32);run.mkdir(parents=True)
    for i,row in enumerate(rows,1):
        tid=row["target_id"];d=run/tid;d.mkdir()
        ledger={"mode":"surface_ledger","events":2,"successful_creations":1,"failed_creations":int(i==2),
                "matched_zero_release_returns":0,"fault_flags":0,"coverage_incomplete":False,
                "observed_live_resources":1,"nominal_live_pixel_bytes":4096,"nominal_peak_pixel_bytes":4096,
                "actual_gpu_bytes_verified":False,"complete_lifetime_verified":False}
        record={"schema":"xbetune-multi-live-v1","status":"observed","run_id":run.name,"sequence":i,
                "bundle_sha256":s["current"]["sha256"],"diagnostic_index_sha256":F.A.digest(idx),
                "target_id":tid,"relative_xbe":row["path"],"original_sha256":row["original_sha256"],
                "clean_sha256":row["clean_sha256"],"patched_sha256":row["controls"]["combined"],
                "ini_name":cfg["name"],"ini_sha256":cfg["sha256"],"remote_ini_verified_before_after":True,
                "full_running_image_hash_verified":False,"individual_compatibility":"unverified","surface_ledger":ledger}
        (d/f"{i:06d}.json").write_text(json.dumps(record))
    monkeypatch.setattr(F,"load",lambda p:(json.loads(p.read_text()),[],48))
    return s,{"members":parents},bundle,run,rows

def test_reconstruct_and_prioritize_only_exact_eligible_members(tmp_path,monkeypatch):
    s,m,bundle,run,rows=fixture(tmp_path,monkeypatch)
    (run/"summary.json").write_text('{"forged":true}')
    leads,warnings=F.collect(tmp_path,s,m)
    a,b=[r["target_id"] for r in rows]
    assert not warnings and set(leads)=={a,b}
    assert leads[b]["max_observed_failed_creations"]==1
    assert F.order([a,b],leads)==[b,a]
    assert F.order([a],leads)==[a]
    assert all(v["automatic_patch_authorized"] is False for v in leads.values())
    for row in m["members"]:
        E.save(tmp_path,{"schema":E.SCHEMA,"target_id":row["target_id"],"path":row["path"],
                         "source_sha256":row["source_sha256"],"hardware":s["hardware"]})
    F.persist(tmp_path,s,leads);F.persist(tmp_path,s,leads)
    assert len(json.loads(E.file(tmp_path,b).read_text())["diagnostic_investigations"])==1

def test_mismatch_rejects_bundle_without_blocking_isolation(tmp_path,monkeypatch):
    s,m,bundle,run,rows=fixture(tmp_path,monkeypatch)
    assert F.collect(tmp_path,{**s,"hardware":{"ram_mb":128}},m)==({},[])
    path=run/rows[1]["target_id"]/"000002.json"
    v=json.loads(path.read_text());v["ini_sha256"]="f"*64;path.write_text(json.dumps(v))
    leads,warnings=F.collect(tmp_path,s,m)
    assert not leads and warnings
    ids=[r["target_id"] for r in rows]
    assert F.order(ids,leads)==ids

def test_faulted_ledger_cannot_prioritize_memory_reduction(tmp_path,monkeypatch):
    s,m,bundle,run,rows=fixture(tmp_path,monkeypatch)
    path=run/rows[1]["target_id"]/"000002.json"
    v=json.loads(path.read_text());v["surface_ledger"].update(fault_flags=1,coverage_incomplete=True,
         observed_live_resources=None,nominal_live_pixel_bytes=None,nominal_peak_pixel_bytes=None)
    path.write_text(json.dumps(v))
    leads,warnings=F.collect(tmp_path,s,m)
    assert not warnings and F.rank(leads[rows[1]["target_id"]])==0
