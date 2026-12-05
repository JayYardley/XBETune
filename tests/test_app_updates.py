import io,json,hashlib,zipfile
from pathlib import Path
import pytest
from xbetune import app_updates as U

APP="xbetune-ini-editor"
SHA="a"*40
def fixture(tmp,rev=97):
    p=tmp/"test.zip"
    identity={"schema":"xbetune-build-identity-v1","application":APP,"development_revision":rev,"commit":SHA,"build_origin":"ci_checkout"}
    with zipfile.ZipFile(p,"w") as z:
        for name in U.required(APP):
            z.writestr(APP+"/"+name,json.dumps(identity) if name=="BUILD-IDENTITY.json" else b"MZ fixture")
        z.writestr(APP+"/_internal/python.dll",b"runtime")
    tag="v0.6.2-debug.999"
    row={"asset":U.asset_name(APP),"revision":rev,"commit":SHA,"sha256":U.digest(p),"size":p.stat().st_size}
    release={"tag_name":tag,"assets":[{"name":row["asset"],"state":"uploaded","id":1,"size":row["size"],"digest":"sha256:"+row["sha256"],"browser_download_url":U.BASE+tag+"/"+row["asset"]}]}
    return p,row,release
def test_side_by_side_and_downgrade_rejected(tmp_path):
    p,row,release=fixture(tmp_path)
    class Response(io.BytesIO):
        def geturl(self):return "https://github.com/example"
    root=tmp_path/"apps"
    old=root/APP/"old";old.mkdir(parents=True);(old/"keep.ini").write_text("user")
    out=U.install(APP,release,row,root=root,opener=lambda *a,**k:Response(p.read_bytes()))
    assert U.selected(APP,root)[0]==out
    assert (old/"keep.ini").read_text()=="user"
    with pytest.raises(ValueError,match="No newer"):U.install(APP,release,row,root=root)
    (out/(APP+".exe")).write_bytes(b"corrupt")
    assert U.selected(APP,root) is None
def test_wrong_hash_does_not_activate(tmp_path):
    p,row,release=fixture(tmp_path)
    with pytest.raises(ValueError,match="checksum"):U.install(APP,release,{**row,"sha256":"0"*64},root=tmp_path/"apps")
    assert U.selected(APP,tmp_path/"apps") is None
def test_unsafe_and_cross_app_archive_rejected(tmp_path):
    p,row,_=fixture(tmp_path)
    with zipfile.ZipFile(p,"a") as z:z.writestr(APP+"/../outside.exe",b"bad")
    with pytest.raises(ValueError,match="Unsafe"):U.unpack(p,tmp_path/"out",APP,row)
    assert not (tmp_path/"out/outside.exe").exists()


def test_lock_prevents_concurrent_activation(tmp_path):
    with U.installation_lock(APP,tmp_path):
        with pytest.raises(ValueError,match="already updating"):
            with U.installation_lock(APP,tmp_path):pass
    with U.installation_lock(APP,tmp_path):pass

def test_independent_index_checks_all_assets(tmp_path):
    tag="v0.6.2-debug.99";assets=[];rows={}
    for i,app in enumerate(U.APPS,1):
        name=U.asset_name(app);row={"asset":name,"revision":98+i,"commit":SHA,"size":100+i,"sha256":"a"*64};rows[app]=row
        assets.append({"name":name,"state":"uploaded","id":i,"size":row["size"],"digest":"sha256:"+row["sha256"],"browser_download_url":U.BASE+tag+"/"+name})
    release={"tag_name":tag,"assets":assets}
    index={"schema":"xbetune-app-updates-v1","tag":tag,"applications":rows}
    assert U.validate_index(index,release)==rows
    rows[APP]["size"]+=1
    with pytest.raises(ValueError):U.validate_index(index,release)

def test_release_check_has_bounded_wait_and_cancellation(monkeypatch):
    import threading,time
    gate=threading.Event();entered=threading.Event()
    def hung(**kw):
        entered.set();gate.wait(2);return {"late":True},{}
    monkeypatch.setattr(U,"_check",hung)
    try:
        start=time.monotonic()
        with pytest.raises(ValueError,match="timed out"):U.check(timeout=.1)
        assert entered.is_set() and time.monotonic()-start<1
        with pytest.raises(ValueError,match="cancelled"):U.check(stopped=lambda:True)
    finally:gate.set()

def test_release_check_reports_stages_and_result(monkeypatch):
    seen=[]
    def check(**kw):
        kw["stage"]("release list");kw["stage"]("index")
        return {"tag_name":"test"},{"app":{"revision":101}}
    monkeypatch.setattr(U,"_check",check)
    assert U.check(stage=seen.append)==({"tag_name":"test"},{"app":{"revision":101}})
    assert seen==["release list","index"]

def test_release_check_surfaces_error(monkeypatch):
    def fail(**kw):raise ValueError("HTTP 403: rate limited")
    monkeypatch.setattr(U,"_check",fail)
    with pytest.raises(ValueError,match="rate limited"):U.check()
