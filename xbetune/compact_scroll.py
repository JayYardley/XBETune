"""Keep ordinary Qt views within the viewport without hiding their controls.

Qt's widgetResizable alone will not override a child's minimumSizeHint:
a wide tab, report grid or a translated button can silently force a scroll
content widget wider than a narrow window. Width is allowed to shrink while
QFormLayout wraps rows and vertical content remains scrollable.
"""
from PySide6 import QtCore as C, QtWidgets as W


def configure_vertical_scroller(scroll, content):
    """Opt out of descendant-imposed minimum width, never force a fixed pixel width."""
    if not isinstance(scroll, W.QScrollArea) or not isinstance(content, W.QWidget):
        raise TypeError("Expected a Qt scroll area and its content widget")
    content.setMinimumWidth(0)
    content.setSizePolicy(W.QSizePolicy.Ignored, W.QSizePolicy.Preferred)
    if content.layout() is not None:
        content.layout().setSizeConstraint(W.QLayout.SetNoConstraint)
    scroll.setWidgetResizable(True)
    # A horizontal scrollbar is not a substitute for properly fitting content:
    # responsive forms, buttons, labels and the layouts must reflow vertically.
    scroll.setHorizontalScrollBarPolicy(C.Qt.ScrollBarAlwaysOff)
