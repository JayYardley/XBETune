"""Exercise the shared Qt width policy without suppressing vertical scrolling."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")
from PySide6 import QtCore as C, QtWidgets as W
from xbetune.compact_scroll import configure_vertical_scroller


def test_scroller_reflows_long_labels_and_keeps_vertical_access():
    app = W.QApplication.instance() or W.QApplication([])
    scroll = W.QScrollArea()
    content = W.QWidget()
    form = W.QFormLayout(content)
    form.setRowWrapPolicy(W.QFormLayout.WrapLongRows)
    form.setFieldGrowthPolicy(W.QFormLayout.AllNonFixedFieldsGrow)
    labels = []
    for i in range(18):
        label = W.QLabel(("Long diagnostic label " + str(i) + " ") * 6)
        label.setWordWrap(True)
        label.setMinimumWidth(0)
        entry = W.QLineEdit("value")
        entry.setMinimumWidth(0)
        form.addRow(label, entry)
        labels.append(label)
    scroll.setWidget(content)
    configure_vertical_scroller(scroll, content)
    scroll.resize(400, 250)
    try:
        scroll.show()
        for _ in range(5):
            app.processEvents()
        assert content.width() <= scroll.viewport().width()
        assert scroll.horizontalScrollBar().maximum() == 0
        assert scroll.verticalScrollBar().maximum() > 0
        assert all(label.width() > 20 for label in labels)
        for label in labels:
            assert label.height() >= label.heightForWidth(label.width())
    finally:
        scroll.close()
        scroll.deleteLater()
        app.processEvents()
