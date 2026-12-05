"""Modern, restrained native Qt theme. No browser dependencies or custom font files."""


def stylesheet(dark: bool) -> str:
    c = ({"bg":"#101720", "surface":"#1a2532", "surface2":"#202f41", "text":"#ecf2fb",
          "muted":"#a5b3c6", "edge":"#32455b", "accent":"#66a8ff", "hover":"#30445e",
          "selected":"#263e5b", "button":"#26364a", "btntext":"#eef5ff", "accenttext":"#0b2035"}
         if dark else
         {"bg":"#f5f7fb", "surface":"#ffffff", "surface2":"#edf3fa", "text":"#1b2c3f",
          "muted":"#52667d", "edge":"#d6e0ec", "accent":"#176fce", "hover":"#e4edf8",
          "selected":"#dcecff", "button":"#eaf1f9", "btntext":"#1c3655", "accenttext":"#ffffff"})
    return """
        QWidget { font-family: 'Segoe UI', 'Arial', sans-serif; font-size: 10pt; }
        QMainWindow, QWidget#mainContent { background: %(bg)s; color: %(text)s; }
        QTabWidget::pane { border: 0; background: %(bg)s; }
        QTabBar::tab { padding: 11px 18px; margin: 0 3px 3px 0;
                       border-radius: 9px; background: transparent; color: %(muted)s; }
        QTabBar::tab:selected { color: %(text)s; background: %(selected)s; font-weight: 600; }
        QTabBar::tab:hover:!selected { background: %(hover)s; color: %(text)s; }
        QToolBar { spacing: 11px; padding: 9px 14px; border: 0; background: %(surface)s; }
        QToolButton { color: %(text)s; border: 0; border-radius: 8px; padding: 7px; }
        QToolButton:hover { background: %(hover)s; }
        QPushButton { background: %(button)s; color: %(btntext)s; padding: 9px 14px;
                      border: 1px solid %(edge)s; border-radius: 9px; font-weight: 550; }
        QPushButton:hover { background: %(hover)s; border-color: %(accent)s; }
        QPushButton:pressed { background: %(selected)s; }
        QPushButton:disabled { color: %(muted)s; opacity: 0.6; }
        QPushButton#primaryButton { background: %(accent)s; color: %(accenttext)s;
                                   border-color: %(accent)s; font-weight: 700; }
        QPushButton#primaryButton:hover { border-color: %(text)s; }
        QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QPlainTextEdit, QTextEdit,
        QTextBrowser, QListWidget, QTreeWidget, QTableWidget {
            color: %(text)s; background: %(surface)s; border: 1px solid %(edge)s;
            border-radius: 9px; padding: 7px; selection-background-color: %(selected)s;
            selection-color: %(text)s;
        }
        QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus,
        QListWidget:focus, QTreeWidget:focus { border: 1px solid %(accent)s; }
        QComboBox::drop-down { border: 0; padding-right: 5px; }
        QComboBox QAbstractItemView { background: %(surface)s; color: %(text)s;
                                     selection-background-color: %(selected)s; }
        QHeaderView::section { border: 0; border-bottom: 1px solid %(edge)s;
                               background: %(surface2)s; color: %(muted)s;
                               padding: 9px; font-weight: 650; }
        QGroupBox { border: 1px solid %(edge)s; border-radius: 11px;
                    margin-top: 13px; padding: 14px 10px 10px 10px; font-weight: 600; }
        QGroupBox::title { subcontrol-origin: margin; left: 14px; padding: 0 7px; }
        QFrame#surfaceCard { background: %(surface)s; border: 1px solid %(edge)s; border-radius: 13px; }
        QLabel#heroTitle { color: %(text)s; font-size: 27px; font-weight: 750; }
        QLabel#heading { color: %(text)s; font-size: 18px; font-weight: 680; }
        QLabel#mutedText { color: %(muted)s; }
        QStatusBar { color: %(muted)s; background: %(surface)s; }
        QProgressBar { background: %(surface2)s; color: %(text)s; border: 0;
                       min-height: 9px; border-radius: 4px; text-align: center; }
        QProgressBar::chunk { background: %(accent)s; border-radius: 4px; }
        QSplitter::handle { background: %(edge)s; width: 4px; }
        QToolTip { background: %(surface2)s; color: %(text)s; border: 1px solid %(edge)s; padding: 5px; }
    """ % c


def result_button_style(success):
    """Readable pastel semantic buttons in both application themes."""
    base,edge,fg,hover,pressed=("#d6ead9","#a5c9ad","#254d32","#c4e1ca","#afcfb7") if success else ("#f4d6d6","#d8a7a7","#722e34","#efc3c4","#e6afb1")
    return (
        f"QPushButton {{ background: {base}; color: {fg}; border: 1px solid {edge}; border-radius: 8px; padding: 9px 14px; font-weight: 600; }}"
        f"QPushButton:hover {{ background: {hover}; border-color: {fg}; }}"
        f"QPushButton:pressed {{ background: {pressed}; }}"
        "QPushButton:disabled { background: #e1e4e7; color: #777f87; border-color: #c8cdd1; }"
    )
