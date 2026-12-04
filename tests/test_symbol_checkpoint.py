from types import SimpleNamespace
from pathlib import Path
from xbetune import symbols as S
from xbetune.xbe import Xbe
from tests.synth import build

def test_checkpoint_scans_exact_in_memory_bytes(monkeypatch,tmp_path):
    x=Xbe(build())
    original=tmp_path/"source.xbe";original.write_bytes(b"not current bytes")
    x.path=str(original)
    monkeypatch.setattr(S,"helper_path",lambda:"helper")
    def run(args,**kwargs):
        assert Path(args[1]).read_bytes()==bytes(x.data)
        return SimpleNamespace(returncode=0,stdout='{"name":"D3DDevice_Reset","va":69632,"build":3925}\n{"name":"invalid","va":4294967295}\n{}\n')
    monkeypatch.setattr(S.subprocess,"run",run)
    syms,meta=S.scan_checkpoint(x)
    assert list(syms)==[69632]
    assert meta["status"]=="complete" and meta["source_sha256"]==x.sha256()
    assert original.read_bytes()==b"not current bytes"

def test_missing_or_failed_symbol_scan_not_negative_evidence(monkeypatch):
    x=Xbe(build())
    monkeypatch.setattr(S,"helper_path",lambda:None)
    assert S.scan_checkpoint(x)[1]["status"]=="unavailable"
    monkeypatch.setattr(S,"helper_path",lambda:"helper")
    monkeypatch.setattr(S.subprocess,"run",lambda *a,**k:SimpleNamespace(returncode=2,stdout='{"name":"bad","va":69632}'))
    assert S.scan_checkpoint(x)[1]["status"]=="failed"


def test_legacy_partial_analysis_has_explicit_unknown_checkpoint():
    from xbetune.executable_state import describe
    x=Xbe(build())
    info=describe(x,SimpleNamespace(findings=[]))
    assert info["symbol_checkpoint"]=={"status":"unknown","symbols":0}
    assert info["frequency_helpers"]["status"]=="analysis_unavailable"
