import zipfile
from pathlib import Path
import pytest
from xbetune.tool_manager import TOOLS,unpack

def test_safe_archive(tmp_path):
    z=tmp_path/"good.zip";dest=tmp_path/"out";dest.mkdir()
    with zipfile.ZipFile(z,"w") as f:f.writestr("bin/xemu.exe",b"MZ synthetic");f.writestr("LICENSE","test")
    assert unpack(z,dest,TOOLS["xemu"]).name=="xemu.exe"

@pytest.mark.parametrize("name",["../escape.exe","C:/evil.exe","/absolute.exe","bin/CON","bin/abc."])
def test_reject_unsafe_archive(tmp_path,name):
    z=tmp_path/"bad.zip";dest=tmp_path/"out";dest.mkdir()
    with zipfile.ZipFile(z,"w") as f:f.writestr(name,b"MZ")
    with pytest.raises(ValueError):unpack(z,dest,TOOLS["xemu"])

def test_pinned_download_with_mock(tmp_path,monkeypatch):
    from xbetune import tool_manager as tm
    import io,hashlib
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w") as f:f.writestr("xemu.exe",b"MZ synthetic")
    data=buf.getvalue()
    from dataclasses import replace
    monkeypatch.setattr(tm,"supported",lambda:True)
    monkeypatch.setitem(tm.TOOLS,"xemu",replace(tm.TOOLS["xemu"],size=len(data),sha256=hashlib.sha256(data).hexdigest()))
    class Response(io.BytesIO):
        def geturl(self):return "https://github.com/test"
    out=Path(tm.install("xemu",root=tmp_path,opener=lambda *a,**kw:Response(data)))
    assert out.read_bytes()==b"MZ synthetic"
    assert (out.parent/"xbetune-tool.json").is_file()
