"""Synthetic, source-only composition regression; not a physical boot test."""
import struct,sys,shutil
from types import SimpleNamespace
import pytest
from tests.test_xploder_adapter import fixture,fake
from xbetune import shared_diagnostics as S,runtime_inject as J,runtime_io as I
from xbetune import xploder_adapter as X
from xbetune.runtime_readback import load
from xbetune.patch import PatchError
from xbetune.runtime_payload_bundle import BUNDLE
from xbetune.xbe import Xbe

def input_fixture():
    raw=fixture()
    raw[0x1000:0x2000]=bytes(0x1000)
    raw[0x1000:0x1005]=b"\xe8"+struct.pack("<i",0x20-5)
    raw[0x1020]=0xc3
    raw[0x1040:0x1045]=b"\xe8"+struct.pack("<i",0x20-5)
    raw[0x1060]=0xc3
    raw[0x1080:0x1083]=b"\xc2\x18\x00"
    for i,v in enumerate([*I.REQUIRED.values(),181,126,127,0]):
        struct.pack_into("<I",raw,0x2000+4*i,0x80000000|v if v else 0)
    return bytes(raw)

def analysis(x):
    def f(va,name,size,calls=()):
        return SimpleNamespace(va=va,name=name,size=size,calls=calls)
    funcs={0x11000:f(0x11000,"init",5,[(0x11000,0x11020)]),
           0x11020:f(0x11020,"init_target",1),
           0x11040:f(0x11040,"render",5,[(0x11040,0x11060)]),
           0x11060:f(0x11060,"D3DDevicePresent",1),
           0x11080:f(0x11080,"D3DDeviceClear",3)}
    rows={0x11000:[(0x11000,5,"call","0x11020")],
          0x11040:[(0x11040,5,"call","0x11060")],
          0x11080:[(0x11080,3,"ret","0x18")]}
    return SimpleNamespace(xbe=x,funcs=funcs,xrefs={},branch_destinations=(),
                           findings=[],disasm_function=lambda va:rows.get(va,[]))

@pytest.mark.skipif(not BUNDLE.is_file() and (not sys.platform.startswith("linux") or not shutil.which("gcc")),reason="Verified runtime bundle or Linux i386 compiler required")
def test_shared_runtime_and_overlay_composition(tmp_path,monkeypatch):
    from xbetune import diag_overlay_patcher
    raw=input_fixture();p=tmp_path/"original.xbe";p.write_bytes(raw)
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    monkeypatch.setattr(S,"Analyzer",lambda x,**kw:SimpleNamespace(run=lambda:analysis(x)))
    monkeypatch.setattr(diag_overlay_patcher,"dimensions",lambda *a:(640,480))
    kw=dict(relative_xbe="default.xbe",ini_name="xbetune.ini",
            source_sha256=X.sha(raw),init_call=0x11000,helper=helper,runner=fake,
            reviewed=True,heartbeat=True)
    final,m,e,workspace,runtime=S.compose(p,**kw)
    assert p.read_bytes()==X.restore(workspace,e["workspace_journal"])==raw
    assert len(final)==len(workspace)==len(runtime)==len(raw)+32768
    assert m["source_sha256"]==m["configuration"]["source_sha256"]==X.sha(raw)
    assert m["patched_sha256"]==X.sha(final) and not m["guest_verified"]
    assert len({X.sha(v) for v in (raw,workspace,runtime,final)})==4
    assert Xbe(final).read_va(0x11000,5)==Xbe(runtime).read_va(0x11000,5)
    assert Xbe(final).read_va(0x11040,5)!=Xbe(runtime).read_va(0x11040,5)
    root=tmp_path/"probe";J.export(root,final,m)
    manifest,_,size=load(root/"runtime-probe.json")
    assert size==48 and manifest["shared_workspace_structural_verified"]
    with pytest.raises(PatchError,match="overlap"):
        S.compose(p,**{**kw,"init_call":0x11040})
    with pytest.raises(PatchError,match="review"):
        S.compose(p,**{**kw,"reviewed":False})

@pytest.mark.skipif(not BUNDLE.is_file() and (not sys.platform.startswith("linux") or not shutil.which("gcc")),reason="Verified runtime bundle or Linux i386 compiler required")
def test_export_control_bundle_preserves_clean_and_binds_heartbeat_parent(tmp_path,monkeypatch):
    import json
    from xbetune import diag_overlay_patcher
    raw=input_fixture();p=tmp_path/"original.xbe";p.write_bytes(raw)
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    monkeypatch.setattr(S,"Analyzer",lambda x,**kw:SimpleNamespace(run=lambda:analysis(x)))
    monkeypatch.setattr(S,"initialization_candidate",lambda *a:0x11000)
    monkeypatch.setattr(diag_overlay_patcher,"dimensions",lambda *a:(640,480))
    out=tmp_path/"controls"
    result=S.export_reviewed(p,out,relative_xbe="default.xbe",helper=helper,
                              runner=fake,reviewed=True,heartbeat=True)
    assert p.read_bytes()==(out/"clean/default.xbe").read_bytes()==raw
    assert result["mapped_bytes"]==32768 and not result["guest_verified"]
    transfer=out/"copy-to-xbox"
    assert {p.name for p in transfer.iterdir()}=={"default.xbe","xbetune.ini"}
    for name in ("default.xbe","xbetune.ini"):assert (transfer/name).read_bytes()==(out/"combined"/name).read_bytes()
    e=json.loads((out/"composition.json").read_text())
    assert X.restore((out/"storage-only/default.xbe").read_bytes(),e["workspace_journal"])==raw
    m,_,_=load(out/"combined/runtime-probe.json")
    assert m["patched_sha256"]==result["patched_sha256"]
    hb=json.loads((out/"combined/default.xbe.xbetune-overlay-tool.json").read_text())
    assert hb["source_sha256"]==Xbe.load(str(out/"runtime-only/default.xbe")).sha256()
    assert hb["patched_sha256"]==result["patched_sha256"]
    with pytest.raises(PatchError):
        S.export_reviewed(p,out,reviewed=True)

@pytest.mark.skipif(not BUNDLE.is_file() and (not sys.platform.startswith("linux") or not shutil.which("gcc")),reason="Verified runtime bundle or Linux i386 compiler required")
def test_shared_ledger_composition_and_heartbeat_reconstruction(tmp_path,monkeypatch):
    import json
    from xbetune import diag_overlay_patcher,surface_lifetime as L,surface_ledger as G
    from xbetune import reviewed_heartbeat as H
    import xbetune.analysis as A
    raw=bytearray(input_fixture())
    create,release,ct,rt,slot=0x11100,0x11120,0x11140,0x11160,0x13100
    # The output slot must be writable .data, not read-only .rdata.
    raw[0x3100:0x3104]=bytes(4)
    for site,target in ((create,ct),(release,rt)):
        off=0x1000+site-0x11000
        raw[off:off+5]=b"\xe8"+struct.pack("<i",target-site-5)
    p=tmp_path/"source.xbe";p.write_bytes(raw)
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    def fake_analyzer(x,**kw):
        def run():
            res=analysis(x);original=res.disasm_function
            res.disasm_function=lambda va: ([(create,5,"call",hex(ct))] if va==create else original(va))
            return res
        return SimpleNamespace(run=run)
    monkeypatch.setattr(S,"Analyzer",fake_analyzer)
    monkeypatch.setattr(A,"Analyzer",fake_analyzer)
    monkeypatch.setattr(S,"initialization_candidate",lambda *a:0x11000)
    monkeypatch.setattr(diag_overlay_patcher,"dimensions",lambda *a:(640,480))
    monkeypatch.setattr(L,"pair",lambda *a:(create,release,ct,rt,slot))
    out=tmp_path/"controls"
    v=S.export_reviewed(p,out,relative_xbe="default.xbe",helper=helper,runner=fake,
                         reviewed=True,heartbeat=True,ledger=True)
    assert v["ledger"] and v["mapped_bytes"]==32768
    e=json.loads((out/"composition.json").read_text())
    exe=out/"combined/default.xbe"
    d={**e["ledger_review"],"mode":"surface_ledger"}
    L.validate(Xbe.load(str(exe)),d)
    m,_,_=load(out/"combined/runtime-probe.json")
    parts={r["name"]:r for r in m["shared_workspace"]["layout"]["components"]}
    assert parts["ledger-data"]["bytes"]==G.SIZE and parts["ledger-data"]["va"]==d["storage"]
    hb=H.ReviewedHeartbeat.from_files(out/"runtime-only/default.xbe",exe,"D:\\default.xbe",reviewed=True)
    assert hb.ledger_state==d["storage"] and hb.runtime_state==m["state_va"]
    assert p.read_bytes()==bytes(raw)
    with pytest.raises(PatchError,match="overlap"):
        S.compose(p,relative_xbe="default.xbe",ini_name="xbetune.ini",source_sha256=X.sha(raw),
                  init_call=create,helper=helper,runner=fake,reviewed=True,ledger=True)

@pytest.mark.skipif(not BUNDLE.is_file() and (not sys.platform.startswith("linux") or not shutil.which("gcc")),reason="Verified runtime bundle or Linux i386 compiler required")
def test_optional_ledger_preflight_fallback_keeps_runtime_overlay(tmp_path,monkeypatch):
    from xbetune import surface_lifetime as L,diag_overlay_patcher
    p=tmp_path/"source.xbe";p.write_bytes(input_fixture())
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    monkeypatch.setattr(S,"Analyzer",lambda x,**kw:SimpleNamespace(run=lambda:analysis(x)))
    monkeypatch.setattr(S,"initialization_candidate",lambda *a:0x11000)
    monkeypatch.setattr(diag_overlay_patcher,"dimensions",lambda *a:(640,480))
    def unavailable(*args):raise PatchError("No matching release site")
    monkeypatch.setattr(L,"pair",unavailable)
    out=tmp_path/"controls"
    result=S.export_reviewed(p,out,relative_xbe="default.xbe",helper=helper,runner=fake,reviewed=True,ledger=True)
    assert not result["ledger"] and result["ledger_unavailable_reason"]=="No matching release site"
    assert (out/"combined/default.xbe").is_file()
    assert p.read_bytes()==(out/"clean/default.xbe").read_bytes()


@pytest.mark.skipif(not BUNDLE.is_file() and (not sys.platform.startswith("linux") or not shutil.which("gcc")),reason="Verified runtime bundle or Linux i386 compiler required")
@pytest.mark.parametrize("mode,number",[("none",0),("basic",1),("advanced",2)])
def test_three_mode_bundle(tmp_path,monkeypatch,mode,number):
    import json
    from xbetune import diag_overlay_patcher
    raw=input_fixture();p=tmp_path/"original.xbe";p.write_bytes(raw)
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    monkeypatch.setattr(S,"Analyzer",lambda x,**kw:SimpleNamespace(run=lambda:analysis(x)))
    monkeypatch.setattr(S,"initialization_candidate",lambda *a:0x11000)
    monkeypatch.setattr(diag_overlay_patcher,"dimensions",lambda *a:(640,480))
    out=tmp_path/"controls";r=S.export_reviewed(p,out,relative_xbe="default.xbe",helper=helper,runner=fake,reviewed=True,mode=mode,ini_overlay=True,mode_controls=True)
    m,_,size=load(out/"combined/runtime-probe.json");assert size==52 and m["standard_debug_version"]==5
    assert ("overlay_enabled = "+str(number)).encode() in (out/"combined/xbetune.ini").read_bytes()
    meta=json.loads((out/"combined/default.xbe.xbetune-overlay-tool.json").read_text());assert meta["live_default"]==number and meta["overlay_review"]["mode"]=="advanced"
    assert r["mode_controls"] and not r["guest_verified"]
