"""Shared native Qt colours, focus states and readable application surfaces."""


def colours(dark: bool) -> dict:
    return ({
        "bg": "#101820", "surface": "#18232e", "surface2": "#202f3d",
        "text": "#edf3f8", "muted": "#afbfce", "edge": "#3b4e60",
        "accent": "#8cdeb4", "accenttext": "#102d21", "hover": "#2b4050",
        "selected": "#274e43", "button": "#233342", "disabled": "#8293a3",
        "success": "#9de4ba", "successbg": "#203c30", "warning": "#f5d095",
        "warningbg": "#3b3022", "danger": "#ffb9b4", "dangerbg": "#412b31",
        "link": "#9acbff",
    } if dark else {
        "bg": "#f1f5f7", "surface": "#ffffff", "surface2": "#eaf0f4",
        "text": "#172c3b", "muted": "#516677", "edge": "#bdcbd5",
        "accent": "#236b4a", "accenttext": "#ffffff", "hover": "#dfeae8",
        "selected": "#dcefe5", "button": "#edf2f5", "disabled": "#697b89",
        "success": "#225e3d", "successbg": "#e3f2e9", "warning": "#76521b",
        "warningbg": "#fff3dc", "danger": "#8e3038", "dangerbg": "#fbe9e9",
        "link": "#205f9d",
    })


def apply_style(app, dark: bool) -> None:
    """Use the same colours for styled widgets and native Qt child surfaces."""
    from PySide6 import QtGui as G
    app.setStyle("Fusion")
    c = colours(dark)
    palette = G.QPalette()
    for role, key in (
        (G.QPalette.Window, "bg"), (G.QPalette.WindowText, "text"),
        (G.QPalette.Base, "surface"), (G.QPalette.AlternateBase, "surface2"),
        (G.QPalette.ToolTipBase, "surface"), (G.QPalette.ToolTipText, "text"),
        (G.QPalette.Text, "text"), (G.QPalette.Button, "button"),
        (G.QPalette.ButtonText, "text"), (G.QPalette.BrightText, "danger"),
        (G.QPalette.Link, "link"), (G.QPalette.LinkVisited, "link"),
        (G.QPalette.Highlight, "selected"), (G.QPalette.HighlightedText, "text"),
        (G.QPalette.PlaceholderText, "muted"),
    ):
        palette.setColor(role, G.QColor(c[key]))
    for role in (G.QPalette.Text, G.QPalette.ButtonText, G.QPalette.WindowText):
        palette.setColor(G.QPalette.Disabled, role, G.QColor(c["disabled"]))
    app.setPalette(palette)
    app.setProperty("xbetuneDark", bool(dark))
    app.setStyleSheet(stylesheet(dark))


def stylesheet(dark: bool) -> str:
    return """
        QWidget { font-family: 'Segoe UI', 'Arial', sans-serif; font-size: 10pt; }
        QMainWindow, QDialog, QWidget#mainContent, QWidget#workflowContent,
        QScrollArea#workflowScroll, QScrollArea#workflowScroll > QWidget > QWidget {
            background: %(bg)s; color: %(text)s;
        }
        QLabel, QCheckBox, QRadioButton, QGroupBox { color: %(text)s; }
        QTabWidget::pane { border: 0; background: %(bg)s; }
        QTabBar::tab { padding: 10px 17px; margin: 0 3px 3px 0; border-radius: 7px;
                       background: transparent; color: %(muted)s; }
        QTabBar::tab:selected { color: %(text)s; background: %(selected)s; font-weight: 600; }
        QTabBar::tab:hover:!selected { background: %(hover)s; color: %(text)s; }
        QToolBar { spacing: 10px; padding: 8px 14px; border: 0; background: %(surface)s; }
        QToolButton { color: %(text)s; background: transparent; border: 1px solid transparent;
                      border-radius: 7px; padding: 8px 10px; }
        QToolButton:hover, QToolButton:checked { background: %(hover)s; }
        QPushButton { background: %(button)s; color: %(text)s; padding: 10px 16px;
                      border: 1px solid %(edge)s; border-radius: 8px; font-weight: 600; }
        QPushButton:hover { background: %(hover)s; border-color: %(accent)s; }
        QPushButton:pressed { background: %(selected)s; }
        QPushButton#primaryButton { background: %(accent)s; color: %(accenttext)s;
                                   border-color: %(accent)s; font-weight: 700; }
        QPushButton#primaryButton:hover { border-color: %(text)s; }
        QPushButton[result="success"] { color: %(success)s; background: %(successbg)s; }
        QPushButton[result="problem"] { color: %(danger)s; background: %(dangerbg)s; }
        QPushButton:disabled, QPushButton#primaryButton:disabled, QToolButton:disabled {
            background: %(surface2)s; color: %(disabled)s; border-color: %(edge)s;
        }
        QPushButton:focus, QToolButton:focus, QCheckBox:focus, QRadioButton:focus {
            border: 2px solid %(accent)s;
        }
        QCheckBox, QRadioButton { spacing: 9px; padding: 5px 2px; border: 2px solid transparent; }
        QCheckBox::indicator, QRadioButton::indicator { width: 17px; height: 17px; }
        QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QPlainTextEdit, QTextEdit,
        QTextBrowser, QListWidget, QTreeWidget, QTableWidget {
            color: %(text)s; background: %(surface)s; border: 1px solid %(edge)s;
            border-radius: 7px; padding: 8px; selection-background-color: %(selected)s;
            selection-color: %(text)s;
        }
        QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus,
        QPlainTextEdit:focus, QTextEdit:focus, QListWidget:focus, QTreeWidget:focus {
            border: 1px solid %(accent)s;
        }
        QComboBox::drop-down { border: 0; width: 24px; }
        QComboBox QAbstractItemView { background: %(surface)s; color: %(text)s;
                                     selection-background-color: %(selected)s; }
        QMenu { color: %(text)s; background: %(surface)s; border: 1px solid %(edge)s; padding: 6px; }
        QMenu::item { padding: 8px 24px 8px 12px; border-radius: 4px; }
        QMenu::item:selected { background: %(selected)s; }
        QMenu::item:disabled { color: %(disabled)s; }
        QMenu::separator { height: 1px; background: %(edge)s; margin: 5px 8px; }
        QHeaderView::section { border: 0; border-bottom: 1px solid %(edge)s;
                               background: %(surface2)s; color: %(muted)s; padding: 9px; font-weight: 600; }
        QGroupBox { border: 1px solid %(edge)s; border-radius: 10px; margin-top: 15px;
                    padding: 15px 12px 12px; font-weight: 600; }
        QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; }
        QFrame#surfaceCard, QFrame#taskCard, QFrame#companionCard {
            background: %(surface)s; border: 1px solid %(edge)s; border-radius: 12px;
        }
        QWidget#taskCard QLabel, QWidget#companionCard QLabel { background: transparent; }
        QLabel#heroTitle { color: %(text)s; font-size: 22pt; font-weight: 700; }
        QLabel#brandTitle { color: %(text)s; font-size: 18pt; font-weight: 700; }
        QLabel#heading { color: %(text)s; font-size: 13pt; font-weight: 650; }
        QLabel#description { color: %(muted)s; font-size: 11pt; }
        QLabel#mutedText, QLabel#workflowStep, QLabel#sessionStatus { color: %(muted)s; }
        QLabel#revisionBadge { color: %(muted)s; font-size: 9pt; padding: 4px 8px;
                               background: %(surface2)s; border-radius: 5px; }
        QLabel#workflowStage { color: %(muted)s; padding: 9px 10px; border-radius: 6px;
                               border: 1px solid transparent; }
        QLabel#workflowStage[stageState="current"] { color: %(accent)s; background: %(selected)s;
                                                      border-color: %(edge)s; font-weight: 700; }
        QLabel#workflowStage[stageState="past"] { color: %(text)s; }
        QLabel#workflowStatus { color: %(muted)s; padding: 3px 0; font-weight: 600; }
        QLabel#workflowStatus[tone="active"] { color: %(accent)s; }
        QLabel#workflowStatus[tone="warning"] { color: %(warning)s; }
        QLabel#workflowStatus[tone="success"] { color: %(success)s; }
        QLabel#nextStep { color: %(text)s; background: %(surface2)s; border-radius: 7px;
                          padding: 10px 12px; }
        QLabel#onlineSafetyWarning { color: %(warning)s; background: %(warningbg)s;
                                     border-radius: 6px; padding: 8px 10px; }
        QGroupBox#permanentCredits { color: %(muted)s; background: transparent; }
        QGroupBox#permanentCredits QLabel { font-size: 9pt; color: %(muted)s; }
        QStatusBar { color: %(muted)s; background: %(surface)s; }
        QProgressBar { background: %(surface2)s; color: %(text)s; border: 0;
                       min-height: 7px; border-radius: 3px; text-align: center; }
        QProgressBar::chunk { background: %(accent)s; border-radius: 3px; }
        QScrollArea { border: 0; }
        QScrollBar:vertical { background: transparent; width: 10px; margin: 0; }
        QScrollBar::handle:vertical { background: %(edge)s; min-height: 26px; border-radius: 5px; }
        QScrollBar::handle:vertical:hover { background: %(muted)s; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
        QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: transparent; }
        QSplitter::handle { background: %(edge)s; width: 4px; }
        QToolTip { background: %(surface2)s; color: %(text)s; border: 1px solid %(edge)s; padding: 6px; }
    """ % colours(dark)


def result_button_style(success):
    """Legacy standalone buttons retain readable, explicitly labelled outcomes."""
    base, edge, fg, hover = (("#e3f2e9", "#9dbba9", "#225e3d", "#d5e9de") if success
                            else ("#fbe9e9", "#d5aaaa", "#8e3038", "#f5d8d8"))
    return (
        f"QPushButton {{ background: {base}; color: {fg}; border: 1px solid {edge}; border-radius: 8px; padding: 10px 16px; font-weight: 600; }}"
        f"QPushButton:hover {{ background: {hover}; border-color: {fg}; }}"
        f"QPushButton:focus {{ border: 2px solid {fg}; }}"
        "QPushButton:disabled { background: #e8edf0; color: #697b89; border-color: #bdcbd5; }"
    )
