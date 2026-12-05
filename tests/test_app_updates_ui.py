"""Exercise the actual dialog close paths with a non-cooperative worker."""
import os,threading,time
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
import pytest
pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W,QtCore as C,QtTest
from xbetune import app_updates_ui as UI
from xbetune import app_updates as U

@pytest.fixture(scope="module")
def app():
    return W.QApplication.instance() or W.QApplication([])

@pytest.fixture(autouse=True)
def local_only(monkeypatch):
    monkeypatch.setattr(U,"selected",lambda *a:None)
    monkeypatch.setattr(U,"current_revision",lambda *a:99)

def wait(app,condition,timeout=2):
    end=time.monotonic()+timeout
    while not condition() and time.monotonic()<end:
        app.processEvents();QtTest.QTest.qWait(10)
    assert condition()

@pytest.mark.parametrize("how",["x","button","escape","reject"])
def test_close_during_uncooperative_check(app,monkeypatch,how):
    entered=threading.Event();gate=threading.Event()
    def hung(**kw):
        entered.set();gate.wait(5)
        return {"late":True},{"late":{"revision":1000}}
    monkeypatch.setattr(U,"check",hung)
    d=UI.UpdateDialog(None,"XBETune-Debug",True);results=[]
    d.finished.connect(results.append);d.show()
    try:
        wait(app,entered.is_set);job=d.worker
        start=time.monotonic()
        if how=="x":d.close()
        elif how=="button":d.close_btn.click()
        elif how=="escape":QtTest.QTest.keyClick(d,C.Qt.Key_Escape)
        else:d.reject()
        assert not d.isVisible() and d.worker is None and job.cancel.is_set()
        assert results==[int(W.QDialog.DialogCode.Rejected)] and time.monotonic()-start<1
        assert not d.poll_timer.isActive()
        gate.set();job.thread.join(1);app.processEvents()
        assert d.rows=={} and d.release is None
    finally:
        gate.set();d.close();d.deleteLater();app.processEvents()

def test_modal_exec_returns_without_waiting_for_network(app,monkeypatch):
    entered=threading.Event();gate=threading.Event()
    def hung(**kw):entered.set();gate.wait(5);return {},{}
    monkeypatch.setattr(U,"check",hung)
    d=UI.UpdateDialog(None,"XBETune-Debug")
    C.QTimer.singleShot(100,d.close)
    try:
        start=time.monotonic()
        assert d.exec()==int(W.QDialog.DialogCode.Rejected)
        assert entered.is_set() and time.monotonic()-start<2
    finally:gate.set();d.deleteLater();app.processEvents()

def test_check_timeout_retry_ignores_old_completion(app,monkeypatch):
    gate=threading.Event();entered=threading.Event()
    def hung(**kw):
        entered.set();gate.wait(5);return {"late":True},{}
    monkeypatch.setattr(U,"check",hung)
    d=UI.UpdateDialog(None,"XBETune-Debug");d.show()
    try:
        wait(app,entered.is_set);old=d.worker;d.check_deadline=time.monotonic()-1;d.poll_job()
        assert d.worker is None and old.cancel.is_set() and d.check_btn.isEnabled()
        assert "timed out" in d.status.text()
        monkeypatch.setattr(U,"check",lambda **kw:({"tag_name":"new"},{"XBETune-Debug":{"revision":103}}))
        d.check_btn.click();wait(app,lambda:d.worker is None)
        assert d.release=={"tag_name":"new"} and d.rows["XBETune-Debug"]["revision"]==103
        gate.set();old.thread.join(1);app.processEvents()
        assert d.release=={"tag_name":"new"}
        d.close_btn.click();assert not d.isVisible()
    finally:gate.set();d.close();d.deleteLater();app.processEvents()

def test_install_close_detaches_and_requests_cancel(app,monkeypatch):
    gate=threading.Event();entered=threading.Event();observed=[]
    monkeypatch.setattr(U,"check",lambda **kw:({},{"XBETune-Debug":{"revision":103}}))
    def install(*a,**kw):
        entered.set();gate.wait(5);observed.append(kw["stopped"]());raise ValueError("cancelled")
    monkeypatch.setattr(U,"install",install)
    d=UI.UpdateDialog(None,"XBETune-Debug");d.show()
    try:
        wait(app,lambda:d.release is not None);d.update("XBETune-Debug")
        wait(app,entered.is_set);job=d.worker;d.close()
        assert not d.isVisible() and d.worker is None and job.cancel.is_set()
        gate.set();job.thread.join(1);assert observed==[True]
    finally:gate.set();d.close();d.deleteLater();app.processEvents()

def test_close_before_initial_timer_and_native_done_signal(app,monkeypatch):
    called=[]
    monkeypatch.setattr(U,"check",lambda **kw:called.append(1))
    d=UI.UpdateDialog(None,"XBETune-Debug");d.reject();app.processEvents()
    assert not called and d.worker is None
    assert callable(d.done)
    d.deleteLater();app.processEvents()
