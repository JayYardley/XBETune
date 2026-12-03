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
    w=MainWindow(str(tmp_path/"kb.json"));w.xbe=Xbe.load(str(src))
    monkeypatch.setattr(bp,"known_match",lambda x:match)
    w.check_beginner_patch()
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
    dialog.close();w.close()
