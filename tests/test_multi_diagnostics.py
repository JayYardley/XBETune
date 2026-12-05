import hashlib,json
from pathlib import Path
import pytest
from xbetune import multi_diagnostics as D,runtime_config as R,hardware_config as H
from xbetune.patch import PatchError

def ini(d,ram=64):
    return ("["+d["section"]+"]\n"+"".join(f"{k}={v}\n" for k,v in {**H.stock(),"ram_mb":ram}.items())+"runtime_consumer=standard_debug_stream_v2\n").encode("ascii")

def test_merge_scoped_runtime_ini():
    a=R.descriptor("default.xbe","a"*64,"hardware-profile","xbetune-1.ini")
    b=R.descriptor("bin/game.xbe","a"*64,"hardware-profile","xbetune-1.ini")
    data=D.merge_ini([(ini(a),a),(ini(b,128),b)])
    assert H.read_values(data,a["section"])["ram_mb"]==64
    assert H.read_values(data,b["section"])["ram_mb"]==128
    assert a["section"]!=b["section"]
    with pytest.raises(PatchError,match="Duplicate"):D.merge_ini([(ini(a),a),(ini(a),a)])
    with pytest.raises(PatchError,match="unexpected"):D.merge_ini([(ini(a)+b"[extra]\na=1\n",a)])

def test_multi_controls_keep_unsupported_member_and_scope_each_ini(tmp_path,monkeypatch):
    folder=tmp_path/"session";folder.mkdir();clean=folder/"test-multi-fixture"/"game";clean.mkdir(parents=True)
    names=("default.xbe","bin/game.xbe","tools/unsupported.xbe")
    rows=[]
    for i,name in enumerate(names):
        p=clean/name;p.parent.mkdir(exist_ok=True);p.write_bytes(name.encode())
        src=hashlib.sha256(("original"+name).encode()).hexdigest()
        rows.append({"path":name,"source_sha256":src,"patched_sha256":D.A.digest(p),"target_id":D.E.target_id(name,src)})
    (clean/"xbetune.ini").write_bytes(b"original sealed static configuration")
    (clean/"textures.bin").write_bytes(b"texture")
    manifest={"members":rows,"missing_targets":["debug.xbe"],"configuration":{"name":"xbetune.ini","sha256":hashlib.sha256((clean/"xbetune.ini").read_bytes()).hexdigest(),"hardware_defaults":H.stock(),
              "hardware_overrides":{H.section_for(names[1],rows[1]["source_sha256"],"xbetune.ini"):{**H.stock(),"ram_mb":128}}}}
    session={"phase":"test","current":{"directory":"test-multi-fixture","sha256":"d"*64},
             "hardware":{"environment":"original_xbox"}}
    monkeypatch.setattr(D.A,"confirmed_baseline",lambda s:True)
    monkeypatch.setattr(D.M,"verify",lambda *a:(clean/"default.xbe",manifest))
    monkeypatch.setattr(D,"require_copy",lambda *a,**kw:None)
    def export(src,control,*,relative_xbe,ini_name,hardware,**kw):
        if "unsupported" in relative_xbe:raise PatchError("No presentation hook")
        d=R.descriptor(relative_xbe,D.A.digest(src),"hardware-profile",ini_name)
        e={"mapped_bytes":32768}
        for i,(stage,key) in enumerate(zip(D.STAGES,D.KEYS)):
            root=control/stage;root.mkdir(parents=True);exe=root/relative_xbe;exe.parent.mkdir(parents=True,exist_ok=True)
            exe.write_bytes(src.read_bytes()+stage.encode() if i else src.read_bytes());e[key]=D.A.digest(exe)
            if i>=2:
                raw=ini(d,hardware["ram_mb"]);(root/ini_name).write_bytes(raw)
                (root/"runtime-probe.json").write_text(json.dumps({"configuration":d,"ini_sha256":hashlib.sha256(raw).hexdigest()}))
        (control/"composition.json").write_text(json.dumps(e))
        return {"ledger":True}
    monkeypatch.setattr(D.S,"export_reviewed",export)
    monkeypatch.setattr(D,"load",lambda p:(json.loads(Path(p).read_text()),[],48))
    out=folder/"diagnostic-controls-fixture"
    v=D.prepare(folder,session,out,reviewed=True,ledger=True)
    assert (v["instrumented"],v["retained"],v["media"]["ready"])==(2,1,4)
    e=json.loads((out/"multi-diagnostics.json").read_text())
    assert e["missing_targets"]==["debug.xbe"] and e["aggregate_reserved_bytes"]==65536
    for stage in D.STAGES:
        game=out/stage/"game"
        assert (game/names[2]).read_bytes()==(clean/names[2]).read_bytes()
        assert (game/"xbetune.ini").read_bytes()==(clean/"xbetune.ini").read_bytes()
        assert (game/"textures.bin").read_bytes()==b"texture"
        if stage in ("runtime-only","combined"):
            data=(game/"xbetune-1.ini").read_bytes()
            for i,row in enumerate(rows[:2]):
                root=out/"targets"/row["target_id"]/stage
                m=json.loads((root/"runtime-probe.json").read_text())
                assert m["ini_sha256"]==hashlib.sha256(data).hexdigest()
                assert (root/"xbetune-1.ini").read_bytes()==data
                assert H.read_values(data,m["configuration"]["section"])["ram_mb"]==(128 if i else 64)
        else:assert not (game/"xbetune-1.ini").exists()
    assert (clean/names[0]).read_bytes()==names[0].encode()

def test_all_unsupported_retains_inventory_without_creating_game_copies(tmp_path,monkeypatch):
    folder=tmp_path/"session";folder.mkdir()
    game=folder/"test-multi-fixture"/"game";game.mkdir(parents=True)
    exe=game/"default.xbe";exe.write_bytes(b"clean")
    row={"path":"default.xbe","source_sha256":"a"*64,"patched_sha256":D.A.digest(exe)}
    m={"members":[row],"missing_targets":["debug.xbe"]}
    session={"phase":"test","current":{"directory":"test-multi-fixture","sha256":"b"*64},
             "hardware":{"environment":"original_xbox"}}
    monkeypatch.setattr(D.A,"confirmed_baseline",lambda s:True)
    monkeypatch.setattr(D.M,"verify",lambda *a:(exe,m))
    def unsupported(*a,**kw):raise PatchError("No eligible initialization hook")
    monkeypatch.setattr(D.S,"export_reviewed",unsupported)
    out=folder/"diagnostic-controls-unsupported"
    v=D.prepare(folder,session,out,reviewed=True)
    assert v["instrumented"]==0 and v["retained"]==1 and v["media"]["ready"]==0
    data=json.loads((out/"multi-diagnostics.json").read_text())
    assert data["missing_targets"]==["debug.xbe"]
    assert data["members"][0]["reason"]=="No eligible initialization hook"
    assert not (out/"combined").exists()
    assert exe.read_bytes()==b"clean"


def test_merge_v2_and_v4_preserves_exact_member_controls():
    from xbetune.overlay_metrics import ini_fields,KEYS
    a=R.descriptor("default.xbe","a"*64,"hardware-profile","xbetune-1.ini")
    b=R.descriptor("bin/game.xbe","b"*64,"hardware-profile","xbetune-1.ini")
    data=ini(b,128).replace(b"runtime_consumer=standard_debug_stream_v2\n",(ini_fields(settings={k:int(k!="show_fps") for k in KEYS})+"runtime_consumer=standard_debug_metrics_v4\n").encode())
    merged=D.merge_ini([(ini(a),a),(data,b)])
    from xbetune.ini_editor import Document
    d=Document(merged);assert not d.members[a["section"]]["overlay_controls"]
    assert d.overlay_values(b["section"])["show_fps"]==0 and d.overlay_values(b["section"])["show_memory"]==1
    assert d.hardware(b["section"])["ram_mb"]==128
