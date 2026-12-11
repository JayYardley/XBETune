"""Result presentation preserves local evidence and remains usable when resized."""
import hashlib
import json
import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
import pytest
pytest.importorskip("PySide6")
from PySide6 import QtCore as C,QtGui as G,QtWidgets as W
from xbetune import report_ui as RUI,reports as R,test_lab_ui as LUI
from xbetune.patch_summary_ui import PatchDetailsDialog
from xbetune.style import stylesheet

@pytest.fixture(scope="module")
def app():
    return W.QApplication.instance() or W.QApplication([])

def report(outcome="black_screen",baseline="yes"):
    return R.manifest_report(
        {"source_sha256":"a"*64,"patched_sha256":"b"*64,"stage":"display","patch_ids":["fixture"],"target_resolution":[1280,720]},
        {"outcome":outcome,"baseline":baseline,"when":"gameplay","environment":"original_xbox"},
        {"ram_mb":64,"cpu_mhz":733})

def settle(app):
    for _ in range(4):app.processEvents()

def test_outcome_summary_does_not_change_evidence():
    r=report("works");before=json.dumps(r,sort_keys=True)
    heading,context,action=RUI.result_overview(r)
    assert heading=="Worked in this test" and "Original Xbox" in context
    assert "level transition" in action and "verified" not in heading.lower()
    assert json.dumps(r,sort_keys=True)==before
    assert "original game" in RUI.result_overview(report(baseline="unknown"))[2]
    assert "guided investigation" in RUI.result_overview(report("no_patch"))[2]


def test_lab_saves_locally_and_shares_only_on_explicit_action(app,tmp_path,monkeypatch):
    from tests.synth import build
    original=bytes(build());patched=bytearray(original);patched[-4:]=b"TEST"
    path=tmp_path/"test.xbe";path.write_bytes(patched)
    manifest=tmp_path/"test.xbe.xbetune-lab.json"
    manifest.write_text(json.dumps({"schema":"xbetune-lab-v1","output_filename":path.name,
        "source_sha256":hashlib.sha256(original).hexdigest(),"patched_sha256":hashlib.sha256(patched).hexdigest(),
        "stage":"display","patch_ids":["fixture"],"target_resolution":[1280,720]}))
    monkeypatch.setattr(RUI,"report_root",lambda:tmp_path/"reports")
    previews=[];monkeypatch.setattr(RUI,"preview",lambda parent,r:previews.append(r))
    monkeypatch.setattr(W.QMessageBox,"question",lambda *a:pytest.fail("Saving a result must not request sharing"))
    monkeypatch.setattr(W.QMessageBox,"warning",lambda *a:pytest.fail(str(a)))
    def accept(dialog):
        dialog.where.setCurrentIndex(dialog.where.findData("original_xbox"))
        dialog.failure.outcome.setCurrentIndex(dialog.failure.outcome.findData("black_screen"))
        dialog.failure.baseline.setCurrentIndex(dialog.failure.baseline.findData("yes"))
        return W.QDialog.Accepted
    monkeypatch.setattr(LUI.TestReportDialog,"exec",accept)
    w=LUI.TestLabTab()
    try:
        w.last_manifest=str(manifest);w.record_result()
        saved=R.read_reports(tmp_path/"reports")
        assert len(saved)==1 and saved[0]["outcome"]=="black_screen"
        assert saved[0]["patched_sha256"]==hashlib.sha256(patched).hexdigest()
        observation=json.loads(manifest.read_text())["tests"][0]
        assert observation["evidence_status"]=="user_reported_unverified"
        assert observation["internal_render_size"] is None
        assert not previews and w.share_btn.isEnabled()
        assert w.saved_heading.text()=="Black screen" and w.stack.currentIndex()==3
        w.share_btn.click();assert previews==saved
        w.select_saved_test(manifest)
        assert not w.share_btn.isEnabled() and w._last_report is None
        w.share_saved_result();assert previews==saved
    finally:w.close();w.deleteLater();settle(app)


def test_report_dashboard_keeps_json_optional_and_identity_intact(app,tmp_path,monkeypatch):
    r=report();R.store(tmp_path,r);monkeypatch.setattr(RUI,"report_root",lambda:tmp_path)
    w=RUI.ReportDashboard(None)
    try:
        w.show();settle(app)
        assert w.table.topLevelItem(0).text(0)=="Black screen"
        assert w.result_heading.text()=="Black screen"
        assert "Next:" in w.result_action.text()
        assert w.details.isHidden() and not w.technical_toggle.isChecked()
        w.technical_toggle.click();settle(app)
        assert w.details.isVisible()
        assert r["source_sha256"] in w.details.toPlainText()
        assert r["patched_sha256"] in w.details.toPlainText()
        assert R.read_reports(tmp_path)==[r]
    finally:w.close();w.deleteLater();settle(app)


@pytest.mark.parametrize("dark",[False,True])
@pytest.mark.parametrize("kind",["report","lab","dashboard"])
def test_result_views_have_no_horizontal_overflow(app,tmp_path,monkeypatch,dark,kind):
    monkeypatch.setattr(RUI,"report_root",lambda:tmp_path)
    w={"report":LUI.TestReportDialog,"lab":LUI.TestLabTab,"dashboard":lambda:RUI.ReportDashboard(None)}[kind]()
    try:
        w.setStyleSheet(stylesheet(dark));w.show()
        if kind=="report":w.measurements_toggle.setChecked(True)
        for width,height in ((400,500),(630,500),(900,700),(400,500)):
            w.resize(width,height);settle(app)
            scroll=w.findChild(W.QScrollArea)
            assert scroll.widget().width()<=scroll.viewport().width()
            assert scroll.horizontalScrollBar().maximum()==0
        w.setStyleSheet(stylesheet(dark)+"\nQWidget { font-size: 14pt; }")
        w.resize(630,500);settle(app)
        scroll=w.findChild(W.QScrollArea)
        assert scroll.widget().width()<=scroll.viewport().width()
        assert scroll.horizontalScrollBar().maximum()==0
    finally:w.close();w.deleteLater();settle(app)


def test_screenshot_comparison_reflows_without_changing_images(app,tmp_path):
    paths=[]
    for name,color,size in (("before.png","red",C.QSize(640,480)),("after.png","blue",C.QSize(1280,720))):
        image=G.QImage(size,G.QImage.Format_RGB32);image.fill(G.QColor(color))
        path=tmp_path/name;assert image.save(str(path));paths.append(path)
    before=[p.read_bytes() for p in paths]
    w=LUI.ScreenshotDialog(*paths)
    try:
        w.show()
        for width,direction in ((980,W.QBoxLayout.LeftToRight),(500,W.QBoxLayout.TopToBottom),(980,W.QBoxLayout.LeftToRight)):
            w.resize(width,600);settle(app)
            assert w.comparison_row.direction()==direction
            scroll=w.findChild(W.QScrollArea)
            assert scroll.horizontalScrollBar().maximum()==0
            assert all(p.width()<=scroll.viewport().width() for p in w.findChildren(LUI.ScreenshotPreview))
            assert not w.grab().isNull()
        assert [p.image.size() for p in w.findChildren(LUI.ScreenshotPreview)]==[C.QSize(640,480),C.QSize(1280,720)]
        assert [p.read_bytes() for p in paths]==before
    finally:w.close();w.deleteLater();settle(app)


def test_patch_details_preserve_exact_values_with_addresses_optional(app):
    rows=[("display","Requested width","640 px","1280 px","0x11000")]
    w=PatchDetailsDialog([("nested/game.xbe",[1280,720],rows,"unclassified")])
    try:
        assert w.tree.isColumnHidden(4)
        item=w.tree.topLevelItem(0).child(0)
        assert [item.text(i) for i in range(5)]==["Requested width","display","640 px","1280 px","0x11000"]
        w.addresses.setChecked(True);assert not w.tree.isColumnHidden(4)
        assert item.text(4)=="0x11000"
        assert "Requested output" in w.tree.topLevelItem(0).toolTip(0)
    finally:w.close();w.deleteLater();settle(app)
