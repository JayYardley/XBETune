import os,threading,time
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
import pytest
pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W,QtCore as C,QtTest
from xbetune import tool_manager_ui as UI

@pytest.fixture(scope="module")
def app():return W.QApplication.instance() or W.QApplication([])

@pytest.fixture(autouse=True)
def local(monkeypatch):
    monkeypatch.setattr(UI,"configured",lambda k:"")
    monkeypatch.setattr(UI.tm,"supported",lambda:True)

def wait(app,condition):
    end=time.monotonic()+2
    while not condition() and time.monotonic()<end:
        app.processEvents();QtTest.QTest.qWait(10)
    assert condition()

@pytest.mark.parametrize("how",["x","escape","button"])
def test_close_during_stalled_tool_install(app,monkeypatch,how):
    gate=threading.Event();entered=threading.Event();saved=[]
    def hung(*a,**kw):entered.set();gate.wait(5);return "late.exe"
    monkeypatch.setattr(UI.tm,"install",hung)
    d=UI.ToolDialog();d.show();monkeypatch.setattr(d,"save_path",lambda *a:saved.append(a))
    try:
        d.download("xverter");wait(app,entered.is_set);job=d.worker
        start=time.monotonic()
        if how=="x":d.close()
        elif how=="escape":QtTest.QTest.keyClick(d,C.Qt.Key_Escape)
        else:d.close_btn.click()
        assert not d.isVisible() and d.worker is None and job.cancel.is_set()
        assert time.monotonic()-start<1 and not d.poll_timer.isActive()
        gate.set();job.thread.join(1);app.processEvents();assert not saved
    finally:gate.set();d.close();d.deleteLater();app.processEvents()

def test_tool_timeout_and_retry(app,monkeypatch):
    gate=threading.Event();entered=threading.Event();saved=[]
    def hung(*a,**kw):entered.set();gate.wait(5);return "late.exe"
    monkeypatch.setattr(UI.tm,"install",hung)
    d=UI.ToolDialog();d.show();monkeypatch.setattr(d,"save_path",lambda *a:saved.append(a))
    try:
        d.download("xverter");wait(app,entered.is_set);old=d.worker
        d.job_deadline=time.monotonic()-1;d.poll_job()
        assert d.worker is None and old.cancel.is_set() and d.close_btn.isEnabled()
        assert "timed out" in d.details.toPlainText()
        monkeypatch.setattr(UI.tm,"install",lambda *a,**kw:"new.exe")
        d.download("xverter");wait(app,lambda:d.worker is None)
        assert saved==[("xverter","new.exe")]
        gate.set();old.thread.join(1);app.processEvents();assert saved==[("xverter","new.exe")]
    finally:gate.set();d.close();d.deleteLater();app.processEvents()
