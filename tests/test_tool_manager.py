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


def test_local_archive_import_and_cancel(tmp_path,monkeypatch):
    from xbetune import tool_manager as tm
    from dataclasses import replace
    import hashlib
    p=tmp_path/"local.zip"
    with zipfile.ZipFile(p,"w") as z:z.writestr("xemu.exe",b"MZ fixture")
    raw=p.read_bytes();monkeypatch.setattr(tm,"supported",lambda:True)
    monkeypatch.setitem(tm.TOOLS,"xemu",replace(tm.TOOLS["xemu"],size=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
    root=tmp_path/"tools"
    with pytest.raises(ValueError,match="cancel"):
        tm.install("xemu",root=root,local_archive=p,stopped=lambda:True)
    assert not tm.installed("xemu",root)
    result=tm.install("xemu",root=root,local_archive=p)
    assert Path(result).read_bytes()==b"MZ fixture" and p.read_bytes()==raw
    p.write_bytes(b"corrupt")
    with pytest.raises(ValueError,match="pinned official"):tm.install("xemu",root=root,local_archive=p)
    assert tm.installed("xemu",root)==result

def test_readonly_portable_root_falls_back(tmp_path,monkeypatch):
    from xbetune import tool_manager as tm
    blocked=tmp_path/"blocked";blocked.write_text("not a directory")
    other=tmp_path/"local"
    monkeypatch.setattr(tm,"roots",lambda:(blocked,other))
    assert tm.install_root()==other

def test_official_download_refuses_untrusted_redirect(tmp_path):
    import io
    from xbetune.release_download import download
    class Response(io.BytesIO):
        def geturl(self):return "https://evil.example/asset"
    out=tmp_path/"asset"
    with pytest.raises(ValueError,match="Unexpected release download host"):
        download(["https://github.com/test"],out,limit=100,verify=lambda p:True,opener=lambda *a,**k:Response(b"data"))
    assert not out.exists()

def test_windows_https_fallback(tmp_path,monkeypatch):
    from xbetune import release_download as d
    path=tmp_path/"asset"
    monkeypatch.setattr(d,"system_curl",lambda:Path("fixture"))
    def fail(*a,**k):raise OSError("certificate or proxy unavailable")
    monkeypatch.setattr(d,"python_download",fail)
    def fallback(url,p,*a,**k):p.write_bytes(b"asset")
    monkeypatch.setattr(d,"curl_download",fallback)
    d.download(["https://github.com/test"],path,limit=10,verify=lambda p:p.read_bytes()==b"asset")
    assert path.read_bytes()==b"asset"

def test_stalled_route_falls_back_without_late_overwrite(tmp_path,monkeypatch):
    import threading,time
    from xbetune import release_download as d
    gate=threading.Event();entered=threading.Event();out=tmp_path/"asset"
    monkeypatch.setattr(d,"system_curl",lambda:Path("fixture"))
    def hung(url,p,*args,**kw):
        entered.set();gate.wait(3);p.write_bytes(b"late")
    def fallback(url,p,*args,**kw):p.write_bytes(b"good")
    monkeypatch.setattr(d,"python_download",hung);monkeypatch.setattr(d,"curl_download",fallback)
    try:
        start=time.monotonic()
        d.download(["https://github.com/test"],out,limit=4,verify=lambda p:p.read_bytes()==b"good",idle_seconds=.15)
        assert entered.is_set() and time.monotonic()-start<2 and out.read_bytes()==b"good"
        gate.set()
        end=time.monotonic()+2
        while list(tmp_path.glob("*.part")) and time.monotonic()<end:time.sleep(.02)
        assert not list(tmp_path.glob("*.part")) and out.read_bytes()==b"good"
    finally:gate.set()

def test_cancel_stalled_download_returns_without_waiting(tmp_path,monkeypatch):
    import threading,time
    from xbetune import release_download as d
    gate=threading.Event();entered=threading.Event();out=tmp_path/"asset"
    def hung(*a,**kw):entered.set();gate.wait(3)
    monkeypatch.setattr(d,"python_download",hung)
    try:
        start=time.monotonic()
        with pytest.raises(ValueError,match="cancelled"):
            d.download(["https://github.com/test"],out,limit=10,verify=lambda p:True,opener=lambda *a:None,stopped=entered.is_set)
        assert time.monotonic()-start<2 and not out.exists()
    finally:gate.set()

def test_prefer_windows_transport(tmp_path,monkeypatch):
    from xbetune import release_download as d
    seen=[]
    monkeypatch.setattr(d,"system_curl",lambda:Path("fixture"))
    def fallback(url,p,*a,**kw):p.write_bytes(b"good")
    monkeypatch.setattr(d,"curl_download",fallback)
    d.download(["https://github.com/test"],tmp_path/"asset",limit=4,verify=lambda p:p.read_bytes()==b"good",prefer_system=True,stage=seen.append)
    assert seen==["Windows HTTPS"]
