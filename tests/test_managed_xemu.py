from pathlib import Path
import hashlib,zipfile
import pytest
from xbetune import managed_xemu as M
from xbetune.xemu_firmware import Firmware,private_config

def archive_fixture(tmp_path,monkeypatch):
    root=tmp_path/"oxos";root.mkdir()
    archive=root/M.NAME
    data=b"\xaa"*(1024*1024)
    with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr(M.MEMBER,data)
        z.writestr("OXOS/trainers/unused.etm",b"unused")
        z.writestr("../bad",b"unused")
    monkeypatch.setattr(M,"SIZE",archive.stat().st_size)
    monkeypatch.setattr(M,"SHA256",hashlib.sha256(archive.read_bytes()).hexdigest())
    return root,data

def test_pinned_archive_only_installs_bios(tmp_path,monkeypatch):
    root,data=archive_fixture(tmp_path,monkeypatch)
    path=Path(M.ensure(root))
    assert path.read_bytes()==data
    assert {p.name for p in root.iterdir()}=={M.NAME,M.BIOS}
    assert M.cached(root)==str(path.resolve())
    path.write_bytes(b"x"*len(data))
    assert not M.cached(root)
    assert Path(M.ensure(root)).read_bytes()==data

def test_managed_no_mcpx_custom_requires_mcpx(tmp_path,monkeypatch):
    root,_=archive_fixture(tmp_path,monkeypatch)
    bios=M.ensure(root);hdd=tmp_path/"disk";hdd.write_bytes(b"x")
    p=Firmware("",bios,str(hdd),"","oxos")
    with private_config(p,tmp_path/"disc.iso",64) as config:
        assert 'bootrom_path = ""' in config.read_text()
        assert not (config.parent/"mcpx.bin").exists()
        assert 'mem_limit = "64"' in config.read_text()
        assert p.evidence()["retail_kernel_equivalent"] is False
    with pytest.raises(ValueError):Firmware("",bios,str(hdd)).validated()

def test_custom_fallback_never_mixes_evidence(monkeypatch):
    from types import SimpleNamespace
    custom=SimpleNamespace(kind="custom");custom.validated=lambda:custom
    monkeypatch.setattr(M,"managed_firmware",lambda **kw:"managed")
    calls=[]
    def run(folder,s,exe,firmware,*args,**kw):
        calls.append(firmware)
        return {"status":"inconclusive","reason":"no boot"} if firmware=="managed" else {"status":"observed","useful":True,"available_pages":10}
    monkeypatch.setattr("xbetune.native_xemu.run",run)
    result=M.run_preferred(None,{},"exe",M.Request(custom),"pack","")
    assert calls==["managed",custom]
    assert result["available_pages"]==10 and result["firmware_profile"]["kind"]=="custom"
    assert len(result["firmware_attempts"])==2 and not result["physical_hardware_verified"]

def test_successful_managed_run_does_not_fallback(monkeypatch):
    monkeypatch.setattr(M,"managed_firmware",lambda **kw:"managed")
    monkeypatch.setattr("xbetune.native_xemu.run",lambda *a,**kw:{"status":"observed","useful":True})
    result=M.run_preferred(None,{},"exe",M.Request(object()),"pack","")
    assert len(result["firmware_attempts"])==1

def test_emulator_diagnostics_do_not_require_cerbios(tmp_path):
    from xbetune.native_continuation import diagnostic_supported,physical_supported
    game=tmp_path/"game";game.mkdir()
    s={"source":str(game),"hardware":{"environment":"original_xbox","ram_mb":64,"bios":"other"}}
    assert diagnostic_supported(s) and not physical_supported(s)
    s["source"]=str(game/"default.xbe")
    assert not diagnostic_supported(s)

def test_retry_reuses_one_verified_disc(tmp_path,monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace
    from xbetune.native_xemu import prepare_disc
    original=tmp_path/"original";original.mkdir()
    candidate=tmp_path/"probe.xbe";candidate.write_bytes(b"probe")
    custom=SimpleNamespace(kind="custom");custom.validated=lambda:custom
    monkeypatch.setattr(M,"managed_firmware",lambda **kw:"managed")
    builds=[];discs=[];reused=[]
    @contextmanager
    def source(*a):yield original/"default.xbe",original
    monkeypatch.setattr("xbetune.auto_pipeline.source_game",source)
    monkeypatch.setattr("xbetune.auto_pipeline.checked_source",lambda *a:None)
    def build(media,xbe,disc,*a,**kw):
        builds.append(disc);disc.write_bytes(b"verified")
        return {"xbe_readback_verified":True}
    monkeypatch.setattr("xbetune.bridge_xemu.build_test_xiso",build)
    def run(folder,s,exe,firmware,packer,converter,**kw):
        disc,hit=prepare_disc(tmp_path,s,{"path":candidate,"patched_sha256":"b"*64},packer,converter,progress=kw["progress"],stopped=kw["stopped"],cache=kw["media_cache"])
        discs.append(disc);reused.append(hit)
        assert disc.read_bytes()==b"verified"
        return {"status":"inconclusive" if firmware=="managed" else "observed","media_reused":hit}
    monkeypatch.setattr("xbetune.native_xemu.run",run)
    result=M.run_preferred(tmp_path,{"source":str(original),"source_sha256":"a"*64},"exe",M.Request(custom),"pack","")
    assert len(builds)==1 and discs[0]==discs[1] and reused==[False,True]
    assert result["firmware_attempts"][1]["media_reused"] is True
    assert not discs[0].exists()

def test_local_probe_rejection_does_not_retry_firmware(monkeypatch):
    from types import SimpleNamespace
    custom=SimpleNamespace(kind="custom");custom.validated=lambda:custom
    monkeypatch.setattr(M,"managed_firmware",lambda **kw:"managed")
    calls=[]
    def run(folder,s,exe,firmware,*args,**kw):
        calls.append(firmware)
        return {"status":"probe_blocked","failure_stage":"local_probe_validation","emulator_launched":False}
    monkeypatch.setattr("xbetune.native_xemu.run",run)
    r=M.run_preferred(None,{},"exe",M.Request(custom),"pack","")
    assert calls==["managed"]
    assert r["firmware_attempts"][0]["emulator_launched"] is False
