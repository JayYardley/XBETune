from xbetune import xemu_host as H

def test_host_readiness_is_not_boot_proof(tmp_path,monkeypatch):
    monkeypatch.setattr(H.shutil,"which",lambda name:None)
    r=H.inspect()
    assert set(r["missing"])=={"xemu","xdvdfs","mcpx","bios","hdd"}
    assert not r["inputs_present"] and not r["boot_verified"]
    p=tmp_path/"tool";p.write_bytes(b"tool");p.chmod(0o755)
    r=H.inspect(xemu=p,xdvdfs=p,mcpx=p,bios=p,hdd=p)
    assert r["inputs_present"] and not r["boot_verified"] and not r["rendering_verified"]
    assert r["firmware_and_hdd"]["hdd"]["bytes"]==4
