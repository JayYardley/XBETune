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


def test_archives_retained_and_install_reused(tmp_path,monkeypatch):
    from xbetune import tool_manager as tm
    from dataclasses import replace
    import io,hashlib
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w") as f:f.writestr("bin/xdvdfs.exe",b"MZ fixture")
    data=buf.getvalue()
    monkeypatch.setattr(tm,"supported",lambda:True)
    monkeypatch.setitem(tm.TOOLS,"xdvdfs",replace(tm.TOOLS["xdvdfs"],size=len(data),sha256=hashlib.sha256(data).hexdigest()))
    calls=[]
    class Response(io.BytesIO):
        def geturl(self):return "https://release-assets.githubusercontent.com/test"
    def opener(*a,**kw):
        calls.append(1)
        if len(calls)==1:raise OSError("temporary download error")
        return Response(data)
    path=tm.install("xdvdfs",root=tmp_path,opener=opener)
    assert len(calls)==2
    assert (tmp_path/"downloads"/tm.archive_name(tm.TOOLS["xdvdfs"])).read_bytes()==data
    assert tm.installed("xdvdfs",tmp_path)==path
    assert tm.install("xdvdfs",root=tmp_path,opener=opener)==path and len(calls)==2

def test_raw_converter_download(tmp_path,monkeypatch):
    from xbetune import tool_manager as tm
    from dataclasses import replace
    import io,hashlib
    data=b"MZ fixture converter"
    monkeypatch.setattr(tm,"supported",lambda:True)
    monkeypatch.setitem(tm.TOOLS,"xverter",replace(tm.TOOLS["xverter"],size=len(data),sha256=hashlib.sha256(data).hexdigest()))
    class Response(io.BytesIO):
        def geturl(self):return "https://github.com/test"
    path=Path(tm.install("xverter",root=tmp_path,opener=lambda *a,**kw:Response(data)))
    assert path.name=="xverter.exe" and path.read_bytes()==data
    assert tm.installed("xverter",tmp_path)==str(path)
