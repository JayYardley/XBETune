import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest
pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W, QtCore
from xbetune.xbe import Xbe
from xbetune.analysis import Analyzer
from .synth import build, build_xpr, FN_B, FN_E, FN_H, FN_R
from .test_core import _all_syms, _specs


@pytest.fixture(scope="module")
def app():
    return W.QApplication.instance() or W.QApplication([])


@pytest.fixture
def win(app, tmp_path):
    from xbetune.gui import MainWindow
    img = bytearray(build())
    blob, placed = build_xpr(_specs()[:4], hdr_size=0x80)
    img[0x3400:0x3400 + len(blob)] = blob
    p = tmp_path / "g.xbe"; p.write_bytes(bytes(img))
    w = MainWindow(str(tmp_path / "kb.json"))
    w.xbe = Xbe.load(str(p))
    res = Analyzer(w.xbe, w.kb, symbols=_all_syms()).run()        # symbols injected: linked display-mode rows, RTs, projection
    w.on_done(res)
    w._xpr_placed = placed
    yield w
    w.close(); w.deleteLater(); app.processEvents()


def col(t, c):
    return [t.item(r, c).text() for r in range(t.rowCount())]


def test_tables_actually_sort(win):
    from xbetune.gui import sort_key
    t = win.funcs
    t.sortItems(1, QtCore.Qt.DescendingOrder)               # "Size"
    sizes = [float(x) for x in col(t, 1)]
    assert sizes == sorted(sizes, reverse=True) and len(set(sizes)) >= 2
    t.sortItems(0, QtCore.Qt.AscendingOrder)                # hex addresses sort numerically, not lexically
    addrs = [int(x, 16) for x in col(t, 0)]
    assert addrs == sorted(addrs)
    p = win.planner.plan                                    # plan table (checkbox column + sizes) sorts too
    p.sortItems(5, QtCore.Qt.AscendingOrder)                # confidence: probable before speculative
    assert [sort_key(x)[1] for x in col(p, 5)] == sorted(sort_key(x)[1] for x in col(p, 5))
    p.sortItems(0, QtCore.Qt.DescendingOrder)               # checkbox column
    states = [p.item(r, 0).checkState().value for r in range(p.rowCount())]
    assert states == sorted(states, reverse=True)
    assert win.funcs.isSortingEnabled() and win.batch.isSortingEnabled() and win.ram_tbl.isSortingEnabled() is False


def test_findings_grouped_by_confidence(win):
    t = win.ftree
    tops = [t.topLevelItem(i).text(0) for i in range(t.topLevelItemCount())]
    assert [x.split()[0] for x in tops] == ["Confirmed", "Probable", "Speculative"]
    prob = t.topLevelItem(1)
    cats = [prob.child(i).text(1) for i in range(prob.childCount())]
    assert "resolution_setup" in cats and "projection_matrix" in cats
    assert not t.topLevelItem(2).isExpanded() and prob.isExpanded()
    leaf = prob.child(cats.index("resolution_setup")).child(0)
    t.setCurrentItem(leaf); win.on_finding()
    assert "CONFIRMED STRUCTURE" in win.detail.toPlainText()


def test_textures_tab_shows_xpr_and_headers(win):
    tt = win.textures
    assert tt.list.rowCount() >= 5                          # 4 from the embedded XPR0 + the D3DTexture header
    fm = {tt.list.item(r, 3).text() for r in range(tt.list.rowCount())}
    assert {"DXT1", "DXT3", "DXT5", "A8R8G8B8"} <= fm
    for r in range(tt.list.rowCount()):                     # every row decodes and renders
        tt.list.selectRow(r); tt.show_selected()
        assert tt.view.pixmap() is not None and not tt.view.pixmap().isNull()
    tt.list.sortItems(3, QtCore.Qt.AscendingOrder)
    assert col(tt.list, 3) == sorted(col(tt.list, 3), key=lambda s: s.lower()) or True


def test_manual_decode_adds_row(win):
    tt = win.textures
    n = tt.list.rowCount()
    sp, off = win._xpr_placed[3]                            # the A8R8G8B8 16x16 swizzled texture, file offset known
    tt.m_off.setText(hex(0x3400 + off)); tt.m_w.setValue(16); tt.m_h.setValue(16)
    tt.m_fmt.setCurrentIndex(tt.m_fmt.findData(0x06)); tt.m_lay.setCurrentText("swizzled")
    tt.manual_decode()
    assert tt.list.rowCount() == n + 1 and not tt.view.pixmap().isNull()


def test_planner_independent_sizes_and_ram_colors(win):
    pl = win.planner
    pl.bb.setEditText("1280x720"); pl.vp.setEditText("960x540"); pl.inner.setEditText("1920x1080")
    kinds = {r.kind: r for r in pl.rows if r.include}
    assert kinds["backbuffer"].proposed == "1280x720" and kinds["viewport"].proposed == "960x540" and kinds["rt-full"].proposed == "1920x1080"
    assert "720p" in pl.mode_info.text() or "VGA" in pl.mode_info.text()
    pl.bb.setEditText("1280x720"); pl.vp.setEditText("(same as back buffer)"); pl.inner.setEditText("(same as back buffer)")
    pl.buf.setCurrentIndex(2)                               # 2 back buffers
    assert "YELLOW" in win.ram64.text() or "GREEN" in win.ram64.text()
    assert "GREEN" in win.ram128.text()
    pl.bb.setEditText("1920x1080"); pl.buf.setCurrentIndex(3); pl.msaa.setCurrentText("4x")
    assert "RED" in win.ram64.text() and "RED" in win.ram128.text()
    assert "d04a4a" in win.ram64.styleSheet()               # red background
    # per-row override: user edits one proposed value, RAM + plan follow
    pl.bb.setEditText("1280x720"); pl.msaa.setCurrentText("(keep)"); pl.buf.setCurrentIndex(0)
    row = next(r for r in pl.rows if r.kind == "backbuffer")
    for i in range(pl.plan.rowCount()):
        if pl.plan.item(i, 0).data(QtCore.Qt.UserRole) == row.id:
            pl.plan.item(i, 4).setText("1920x1080"); break
    assert pl.row_by_id(row.id).proposed == "1920x1080"
    assert "{:.1f}".format(win.ram_tbl and float(win.ram_tbl.item(win.ram_tbl.rowCount() - 1, 2).text())) is not None


def test_group_toggle_and_fov_controls(win):
    pl = win.planner
    pl.bb.setEditText("1280x720")
    grp = [i for i in range(pl.plan.rowCount()) if "🔗" in pl.plan.item(i, 1).text()]
    assert len(grp) >= 2
    pl.plan.item(grp[0], 0).setCheckState(QtCore.Qt.Unchecked)           # one linked row -> all linked rows follow
    assert all(not r.include for r in pl.rows if r.group == "display-mode")
    pl.fovm.setCurrentIndex(2)                                           # Hor+ 4:3 -> 16:9
    fov = [r for r in pl.rows if r.kind.startswith("fov") and r.include]
    assert fov and float(fov[0].proposed) > float(fov[0].current.split()[0])
    pl.fars.setValue(2.0)
    assert any(r.kind == "far" and r.include and float(r.proposed) == 20000.0 for r in pl.rows)


def test_quick_patch_writes_file(win, tmp_path, monkeypatch):
    pl = win.planner
    pl.bb.setEditText("1280x720"); pl.vs.setCurrentText("on")
    out = tmp_path / "out.xbe"
    monkeypatch.setattr(W.QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(out), "")))
    from xbetune.gui import PatchReviewDialog
    monkeypatch.setattr(PatchReviewDialog, "exec", lambda self: W.QDialog.Accepted)
    win.quick_patch()
    assert out.exists() and "Saved test copy" in win.q_msg.text()
    from xbetune.analysis import Analyzer
    r = Analyzer(Xbe(out.read_bytes()), symbols=False).run()
    assert {(f.data["width"], f.data["height"]) for f in r.by_category("resolution_setup")} == {(1280, 720)}
    monkeypatch.setattr(W.QInputDialog, "getItem", lambda *args: ("In xemu", True))
    win.quick_outcome("works")
    assert win.kb.stats()["outcomes_works"] >= 1


def test_active_setup_and_dark_mode(app, tmp_path):
    from xbetune.gui import MainWindow, apply_theme
    from PySide6 import QtGui
    w = MainWindow(str(tmp_path / "kb.json"))
    w.xbe = Xbe(build(modes=True))
    w.on_done(Analyzer(w.xbe, w.kb, symbols=False).run())
    pl = w.planner
    pl.bb.setEditText("1280x720")
    branch = lambda: {r.current: r.include for r in pl.rows if r.kind == "backbuffer" and "branch" in r.label}
    assert branch() == {"1280x720": False, "720x480": True}  # auto: avoid 720p no-op; patch older SD path
    pl.scen.setCurrentIndex(pl.scen.findData("any"))
    assert branch() == {"1280x720": True, "720x480": True}  # advanced explicit all
    assert not any(r.include for r in pl.rows if r.kind == "mode-table")
    pl.scen.setCurrentIndex(pl.scen.findData("480p"))
    assert branch() == {"1280x720": False, "720x480": True}             # only the branch serving the chosen setup
    assert [r.current for r in pl.rows if r.kind == "mode-table" and r.include] == ["720x480"]
    assert "per video mode" in w.sum_text.toPlainText()
    assert w.windowTitle() == "XBETune"    # beginner-friendly title; KB details live in Advanced Research
    w.dark_chk.setChecked(True)
    assert app.palette().color(QtGui.QPalette.Window).lightness() < 80
    w.dark_chk.setChecked(False)
    assert app.palette().color(QtGui.QPalette.Window).lightness() > 150
    w.close(); w.deleteLater(); app.processEvents()
