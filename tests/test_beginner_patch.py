import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
import pytest
from PySide6 import QtWidgets as W
from xbetune.gui import MainWindow
from xbetune.beginner_patch_ui import BeginnerPatchDialog
from xbetune import hd_catalog as hd,beginner_patch as bp
from xbetune.xbe import Xbe
from tests.synth import build

def test_home_known_patch_saves_actual_changed_bytes_and_selects_test(tmp_path,monkeypatch):
    app=W.QApplication.instance() or W.QApplication([])
    src=tmp_path/"original.xbe";original=bytes(build());src.write_bytes(original)
    modified=bytearray(original);modified[-4:]=b"TEST"
    definition={"id":"fixture","name":"Fixture","size":len(original),"md5":hd.md5(original),
                "options":[{"id":"hd","label":"HD","default":True}],"sizes":[len(original)],
                "groups":[{"needs":[0],"runs":[[len(original)-4,original[-4:].hex(),"54455354"]]}],
                "combos":{"0":hd.md5(original),"1":hd.md5(modified)}}
    match=hd.identify(original,[definition])
    w=MainWindow(str(tmp_path/"kb.json"))
    monkeypatch.setattr(bp,"known_match",lambda x:match)
    monkeypatch.setattr(w,"analyse",lambda:pytest.fail("Known revision does not require a scan"))
    w.load(str(src))
    assert w.review_btn.isEnabled()
    output=tmp_path/"patched.xbe"
    monkeypatch.setattr(W.QFileDialog,"getSaveFileName",lambda *a:(str(output),""))
    def execute(dialog):
        assert dialog.save.isEnabled()
        dialog.save.click()
        return dialog.result()
    monkeypatch.setattr(BeginnerPatchDialog,"exec",execute)
    w.review_btn.click()
    assert output.read_bytes()==modified and src.read_bytes()==original
    assert w.tabs.currentWidget() is w.test_lab and w.test_lab.stack.currentIndex()==2
    assert w.test_lab.last_manifest==str(output)+".xbetune-lab.json"
    w.close()

def test_no_automatic_patch_shows_reason(tmp_path,monkeypatch):
    app=W.QApplication.instance() or W.QApplication([])
    w=MainWindow(str(tmp_path/"kb2.json"));w.xbe=Xbe(build())
    monkeypatch.setattr(bp,"available",lambda *a,**k:([],["No matching backbuffer"]))
    dialog=BeginnerPatchDialog(w)
    assert not dialog.save.isEnabled()
    assert "No matching backbuffer" in dialog.details.toPlainText()
    assert "eligible experimental patch" in dialog.info.text()
    assert "validated" not in dialog.info.text().lower()
    assert "Report no usable patch" in dialog.next_step.text()
    assert dialog.saved is None and dialog.next_page is None
    assert dialog.variants.isHidden()
    dialog.close();w.close()


def test_generated_patch_saves_real_byte_changes(tmp_path,monkeypatch):
    # Exercise the real selection, preflight and writer through the new GUI.
    # Synthetic findings are controlled; actual retail XBE compatibility is not inferred.
    from tests.test_test_lab import fake_rows,fake_analysis
    from xbetune import test_lab
    app=W.QApplication.instance() or W.QApplication([])
    src=tmp_path/"original.xbe";original=bytes(build());src.write_bytes(original)
    w=MainWindow(str(tmp_path/"kb3.json"));w.xbe=Xbe.load(str(src));w.res=fake_analysis()
    monkeypatch.setattr(test_lab,"build_plan",lambda res,opts:fake_rows(w.xbe))
    monkeypatch.setattr(bp,"known_match",lambda x:None)
    w.check_beginner_patch()
    output=tmp_path/"generated.xbe"
    monkeypatch.setattr(W.QFileDialog,"getSaveFileName",lambda *a:(str(output),""))
    def execute(dialog):
        assert dialog.save.isEnabled()
        assert "gameplay test is still needed" in dialog.info.text()
        assert "record what happened" in dialog.next_step.text()
        assert not dialog.variants.isHidden()
        dialog.save.click()
        return dialog.result()
    monkeypatch.setattr(BeginnerPatchDialog,"exec",execute)
    w.review_btn.click()
    assert output.is_file() and output.read_bytes()!=original and src.read_bytes()==original
    assert w.test_lab.last_manifest==str(output)+".xbetune-lab.json"
    from xbetune.patch import rollback_from_journal
    recovered=tmp_path/"recovered.xbe"
    rollback_from_journal(str(output),out_path=str(recovered))
    assert recovered.read_bytes()==original
    w.close()
