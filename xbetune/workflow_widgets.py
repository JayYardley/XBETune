"""Small native widgets for the guided desktop flow; no patch or network logic."""
from PySide6 import QtCore as C, QtWidgets as W
from .localization import tr


class ActionButton(W.QPushButton):
    """Keep a real keyboard-accessible button while wrapping long translations."""
    def __init__(self, text, parent=None):
        super().__init__(text, parent)
        self._label = text
        self.setAccessibleName(text)
        self.setSizePolicy(W.QSizePolicy.Preferred, W.QSizePolicy.Minimum)
        self._wrap_timer = C.QTimer(self)
        self._wrap_timer.setSingleShot(True)
        self._wrap_timer.timeout.connect(self.wrap_text)
        self._wrap_timer.start(0)

    def minimumSizeHint(self):
        return C.QSize(120, max(43, self.fontMetrics().height() + 24))

    def sizeHint(self):
        # A temporary narrow layout must not feed wrapped text back into the
        # preferred width and progressively shrink the button on later layouts.
        metrics = self.fontMetrics()
        width = max(metrics.horizontalAdvance(line) for line in self._label.split("\n")) + 40
        if not self.icon().isNull():width += 24
        return C.QSize(min(420, max(180, width)), max(43, metrics.height() + 24))

    def wrap_text(self):
        available = max(60, self.width() - 40 - (24 if not self.icon().isNull() else 0))
        metrics = self.fontMetrics()
        lines = []
        for paragraph in self._label.split("\n"):
            line = ""
            for word in paragraph.split():
                candidate = (line + " " + word).strip()
                if line and metrics.horizontalAdvance(candidate) > available:
                    lines.append(line)
                    line = word
                else:
                    line = candidate
            lines.append(line)
        value = "\n".join(lines)
        if self.text() != value:
            super().setText(value)
        self.setMinimumHeight(max(43, len(lines) * metrics.lineSpacing() + 24))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if event.oldSize().width() != event.size().width():
            self._wrap_timer.start(0)

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() in (C.QEvent.FontChange, C.QEvent.StyleChange) and hasattr(self, "_wrap_timer"):
            self._wrap_timer.start(0)


class WorkflowStrip(W.QWidget):
    """Location in the workflow, never a claim that earlier tests passed."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAccessibleName(tr("Your progress"))
        self.grid = W.QGridLayout(self)
        self.grid.setContentsMargins(0, 0, 0, 0)
        self.grid.setSpacing(6)
        self.labels = []
        self._columns = 0
        for number, name in enumerate(("Choose game", "Prepare", "Test", "Results"), 1):
            label = W.QLabel(str(number) + "  " + tr(name))
            label.setObjectName("workflowStage")
            label.setWordWrap(True)
            label.setSizePolicy(W.QSizePolicy.Ignored, W.QSizePolicy.Preferred)
            self.labels.append(label)
        self.arrange(4)
        self.set_stage(0)

    def arrange(self, columns):
        if self._columns == columns:
            return
        self._columns = columns
        for label in self.labels:
            self.grid.removeWidget(label)
        for i, label in enumerate(self.labels):
            self.grid.addWidget(label, i // columns, i % columns)
        for i in range(4):
            self.grid.setColumnStretch(i, 1 if i < columns else 0)

    def set_stage(self, stage):
        self.setAccessibleDescription(tr("Current step") + ": " + self.labels[stage].text())
        for i, label in enumerate(self.labels):
            label.setProperty("stageState", "current" if i == stage else "past" if i < stage else "future")
            label.setAccessibleDescription(tr("Current step") if i == stage else "")
            label.style().unpolish(label)
            label.style().polish(label)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        # Text metrics also cover translated labels and enlarged system fonts.
        required = sum(label.fontMetrics().horizontalAdvance(label.text()) + 26 for label in self.labels) + 18
        self.arrange(2 if self.width() < required else 4)
