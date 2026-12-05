from pathlib import Path
import pytest
from xbetune import ini_editor as I,hardware_config as H,patch_config as C

def sample():
    rows=[C.single_row(p,{"source_sha256":"a"*64,"patched_sha256":"b"*64,"patch_ids":["resolution"]}) for p in ("default.xbe","Engine/game.xbe")]
    data=C.render(rows,"xbetune.ini",hardware_defaults=H.stock()).replace(b"\n",b"\r\n")
    return b"; keep me\r\n"+data+b"[future:setting]\r\nNewKey = 9  \r\n"

def test_lossless_exact_member_edit_and_backups(tmp_path):
    path=tmp_path/"xbetune.ini";raw=sample();path.write_bytes(raw)
    d=I.load(path);assert d.render()==raw
    root=next(k for k,v in d.members.items() if v["path"]=="default.xbe")
    d.set_hardware(root,{**H.stock(),"cpu_hz":1400000000,"timing_mode":1})
    edited=d.render()
    assert edited.count(b"cpu_hz = 1400000000")==1
    assert edited.count(b"cpu_hz = 733333333")==1
    assert edited.endswith(b"[future:setting]\r\nNewKey = 9  \r\n")
    backup=I.save(path,d);assert backup.read_bytes()==raw and path.read_bytes()==edited
    with pytest.raises(C.ConfigError,match="changed"):I.save(path,d)
    fresh=I.load(path);fresh.set_hardware(root,H.stock())
    second=I.save(path,fresh);assert second!=backup and backup.read_bytes()==raw
    assert path.read_bytes()==raw

def test_copy_and_refusals(tmp_path):
    path=tmp_path/"xbetune.ini";path.write_bytes(sample())
    d=I.load(path);folder=tmp_path/"copy";folder.mkdir()
    I.save(path,d,destination=folder/path.name)
    assert (folder/path.name).read_bytes()==path.read_bytes()
    with pytest.raises(C.ConfigError):I.save(path,d,destination=folder/path.name)
    with pytest.raises(C.ConfigError):I.save(path,d,destination=folder/"other.ini")
    with pytest.raises(C.ConfigError):I.Document(sample()+b"[future:setting]\n")
    with pytest.raises(C.ConfigError):I.Document(b"[other]\nfoo=1\n")
    with pytest.raises(C.ConfigError):I.Document(b"\xff")

def test_diagnostic_and_static_placeholder():
    from xbetune.runtime_config import descriptor
    sec=descriptor("default.xbe","a"*64,"diagnostic-config","xbetune.ini")["section"]
    d=I.Document(("["+sec+"]\nenabled=1\n").encode())
    d.set_diagnostic(sec,0);assert d.render().endswith(b"enabled=0\n")
    with pytest.raises(C.ConfigError):I.Document(("["+sec+"]\nenabled=1\nrelative_ini_json=\"xbetune.ini\"\n").encode())

def test_editor_window_load_and_presets(tmp_path):
    from PySide6 import QtWidgets as W
    from xbetune.ini_editor_ui import IniWindow
    app=W.QApplication.instance() or W.QApplication([])
    path=tmp_path/"xbetune.ini";path.write_bytes(sample())
    w=IniWindow();assert not w.save_btn.isEnabled()
    assert w.open_path(path) and w.member.count()==2
    w.preset.setCurrentIndex(4);assert w.hardware_values()["cpu_hz"]==1400000000
    assert w.stage();assert w.doc.pending[w.active]["timing_mode"]==1
    w.dirty=False;w.close()


def test_runtime_limits_and_future_schema():
    assert I.Document(sample()).render()==sample()
    with pytest.raises(C.ConfigError):I.Document(sample().replace(b"\r\n",b"\r"))
    with pytest.raises(C.ConfigError):I.Document(sample().replace(b"runtime_contract = 2",b"runtime_contract = 99"))
    from xbetune.runtime_config import descriptor
    name=descriptor("default.xbe","a"*64,"diagnostic-config","xbetune.ini")["section"]
    raw=("["+name+"]\nenabled=0\n"+"; padding\n"*1700).encode()
    d=I.Document(raw);d.set_diagnostic(name,1)
    with pytest.raises(C.ConfigError,match="16 KiB"):d.render()

def test_baked_descriptor_is_not_execution_proof(tmp_path):
    from xbetune.runtime_config import descriptor,encode
    d=I.Document(sample());name=next(k for k,v in d.members.items() if v["path"]=="default.xbe")
    m=d.members[name]
    assert "not available" in I.binding_status(tmp_path,name,m,"xbetune.ini")
    (tmp_path/"default.xbe").write_bytes(b"XBEH"+encode(descriptor("default.xbe","a"*64,"hardware-profile","xbetune.ini")))
    assert "execution unverified" in I.binding_status(tmp_path,name,m,"xbetune.ini")
    assert "No matching" in I.binding_status(tmp_path,name,m,"xbetune-1.ini")


def test_scoped_overlay_edits_preserve_hardware_and_comments():
    from xbetune.overlay_metrics import ini_fields
    from xbetune.runtime_config import descriptor
    names=[descriptor(p,"a"*64,"hardware-profile","xbetune.ini")["section"] for p in ("default.xbe","bin/game.xbe")]
    raw="; retained\n"+"".join("["+n+"]\n"+"".join(f"{k}={v}\n" for k,v in H.stock().items())+ini_fields()+"runtime_consumer=standard_debug_metrics_v4\n" for n in names)
    d=I.Document(raw.encode());values=d.overlay_values(names[0]);values["show_fps"]=0
    d.set_overlay(names[0],values);d.set_hardware(names[0],{**H.stock(),"ram_mb":128})
    edited=I.Document(d.render());assert edited.overlay_values(names[0])["show_fps"]==0
    assert edited.overlay_values(names[1])["show_fps"]==1
    assert edited.hardware(names[0])["ram_mb"]==128 and edited.hardware(names[1])["ram_mb"]==64
    assert edited.raw.startswith(b"; retained\n")
    assert d.reader_limit()==I.MAX_BYTES
    with pytest.raises(C.ConfigError):d.set_overlay(names[0],{"show_fps":0})


def test_three_mode_startup_ini():
    from xbetune.runtime_config import descriptor
    name=descriptor("default.xbe","a"*64,"hardware-profile","xbetune.ini")["section"]
    raw=("["+name+"]\n"+"".join(f"{k}={v}\n" for k,v in H.stock().items())+"# Diagnostic Overlay 0 = None, 1 = Basic, 2 = Advanced\noverlay_enabled = 2\nruntime_consumer=standard_debug_mode_v5\n").encode()
    d=I.Document(raw);assert d.overlay_values(name)=={"overlay_enabled":2}
    d.set_overlay(name,{"overlay_enabled":0});assert b"overlay_enabled = 0" in d.render()
    with pytest.raises(C.ConfigError):d.set_overlay(name,{"overlay_enabled":3})
