"""Permanent author acknowledgements shared by all XBETune Suite frontends.

Do not remove these credits when redesigning the UI or updating releases.
See AGENTS.md for the mandatory project attribution policy.
"""
from html import escape
from PySide6 import QtCore as C, QtWidgets as W
from .localization import tr

CONTRIBUTORS=(
    ("mulzoffh","Xbox HD Patcher","https://github.com/mulzoffh/xbox-hd-patcher",
     "For their extensive research with Xbox HD Patcher, which informs XBETune Suite's graphics analysis and patching."),
    ("Grimdoomer","XboxImageXploder","https://github.com/grimdoomer/XboxImageXploder",
     "For XboxImageXploder, the XBE section-expansion tool used by XBETune Suite's shared patch workspace."),
    ("XbSymbolDatabase authors / Cxbx-Reloaded","XbSymbolDatabase","https://github.com/Cxbx-Reloaded/XbSymbolDatabase",
     "For SDK function signatures used by the integrated analysis checkpoints."),
    ("xemu contributors","xemu","https://github.com/xemu-project/xemu",
     "For original Xbox emulation and controlled guest verification."),
    ("xemu project / Matt Borgerson and contributors","Copyright-Free Xbox HDD Image","https://github.com/xemu-project/xemu-hdd-image/releases",
     "For the publicly available test HDD image, separate from the user-supplied MCPX ROM and BIOS."),
    ("kooscode and OXOS contributors","OXOS","https://github.com/kooscode/oxos","For the experimental open Xbox kernel and BIOS used in the managed emulator environment. Official upstream releases; GPL-2.0 and third-party notices apply."),
    ("antangelo and contributors","xdvdfs","https://github.com/antangelo/xdvdfs","For Xbox disc image extraction and packaging."),
    ("blank-query and contributors","xverter","https://github.com/blank-query/xverter","For CCI and Xbox disc image conversion."),
    ("XboxDev contributors","nxdk","https://github.com/XboxDev/nxdk","For kernel ABI documentation and original guest test builds."),
)

def credits_panel(parent=None,*,compact=False):
    panel=W.QGroupBox(tr("Special thanks"),parent)
    panel.setObjectName("permanentCredits")
    layout=W.QVBoxLayout(panel);layout.setContentsMargins(10,8,10,8);layout.setSpacing(4)
    for name,tool,url,reason in (CONTRIBUTORS[:2] if compact else CONTRIBUTORS):
        label=W.QLabel(panel);label.setObjectName("credit_"+name)
        label.setTextFormat(C.Qt.RichText)
        if compact:
            reason=" — "+tr("extensive research" if name=="mulzoffh" else "section expansion tool")
            label.setText(f'<b>{escape(name)}</b> — <a href="{url}">{escape(tool)}</a>{escape(reason)}')
        else:label.setText(f'<b>{escape(name)}</b> — <a href="{url}">{escape(tool)}</a><br>{escape(tr(reason))}')
        label.setWordWrap(True);label.setOpenExternalLinks(True)
        label.setTextInteractionFlags(C.Qt.TextBrowserInteraction)
        layout.addWidget(label)
    if compact:
        others=W.QLabel(" · ".join(f'<a href="{url}">{escape(tool)}</a>' for _,tool,url,_ in CONTRIBUTORS[2:]));others.setWordWrap(True);others.setOpenExternalLinks(True);layout.addWidget(others)
    return panel

class AboutDialog(W.QDialog):
    def __init__(self,parent=None,product="XBETune Suite"):
        super().__init__(parent)
        from . import __version__
        from .branding import display_name
        product=display_name(product)
        self.setWindowTitle(tr("About")+" "+product);self.resize(620,520)
        layout=W.QVBoxLayout(self)
        title=W.QLabel(f"<b>{escape(product)}</b> · {escape(__version__)}")
        layout.addWidget(title)
        desc=W.QLabel(tr("Original Xbox executable analysis, diagnostics and patching."));desc.setWordWrap(True);layout.addWidget(desc)
        scroll=W.QScrollArea();scroll.setWidgetResizable(True);scroll.setWidget(credits_panel(self));layout.addWidget(scroll,1)
        source=W.QLabel('<a href="https://github.com/JayYardley/XBETune">XBETune Suite — GitHub</a>');source.setOpenExternalLinks(True);layout.addWidget(source)
        layout.addStretch()
        buttons=W.QDialogButtonBox(W.QDialogButtonBox.Close);buttons.rejected.connect(self.reject);layout.addWidget(buttons)

def about_button(parent=None,product="XBETune Suite"):
    b=W.QPushButton(tr("About"),parent);b.setObjectName("aboutXBETune")
    b.clicked.connect(lambda:AboutDialog(parent,product).exec())
    return b
