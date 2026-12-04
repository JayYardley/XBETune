"""Shared local-only firmware settings for guided and advanced tests."""
from PySide6 import QtCore, QtWidgets as W
from .localization import tr
from .xemu_firmware import Firmware


def settings():
    return QtCore.QSettings("xbetune", "xbetune")


def current_firmware():
    store = settings()
    return Firmware(**{key: str(store.value("xemu_firmware/" + key, "") or "")
                       for key in ("mcpx", "bios", "hdd", "eeprom")})


def configure_firmware(parent):
    dialog = W.QDialog(parent)
    dialog.setWindowTitle(tr("xemu testing setup"))
    dialog.resize(650, 300)
    layout = W.QVBoxLayout(dialog)
    note = W.QLabel(tr("Supply your own Xbox MCPX boot ROM and flash BIOS, as required by xemu. "
                       "Choose a compatible BIOS and dedicated test HDD image. An EEPROM is optional. "
                       "Files stay on your computer; nothing is uploaded or included in reports. "
                       "Real Xbox debugging does not need these files."))
    note.setWordWrap(True)
    layout.addWidget(note)
    link = W.QLabel('<a href="https://xemu.app/docs/getting-started/">xemu required files and setup guide</a>')
    link.setOpenExternalLinks(True)
    layout.addWidget(link)
    disk_link = W.QLabel('<a href="https://github.com/xemu-project/xemu-hdd-image/releases">Download the free test HDD image</a> — xemu project / Matt Borgerson and contributors. Extract the QCOW2 file and select it below.')
    disk_link.setWordWrap(True)
    disk_link.setOpenExternalLinks(True)
    layout.addWidget(disk_link)
    form = W.QFormLayout()
    fields = {}
    current = current_firmware()
    for key, label, filters in (
        ("mcpx", "MCPX boot ROM (required)", "ROM files (*.bin *.rom);;All files (*)"),
        ("bios", "Flash BIOS (required)", "BIOS files (*.bin *.rom);;All files (*)"),
        ("hdd", "Test HDD image (required)", "Disk images (*.qcow2 *.img *.vhd);;All files (*)"),
        ("eeprom", "EEPROM (optional)", "EEPROM files (*.bin);;All files (*)"),
    ):
        row = W.QWidget()
        horizontal = W.QHBoxLayout(row)
        horizontal.setContentsMargins(0, 0, 0, 0)
        edit = W.QLineEdit(getattr(current, key))
        fields[key] = edit
        horizontal.addWidget(edit, 1)
        button = W.QPushButton(tr("Browse…"))
        def browse(checked=False, field=edit, title=label, pattern=filters):
            path, _ = W.QFileDialog.getOpenFileName(dialog, tr(title), field.text(), pattern)
            if path:
                field.setText(path)
        button.clicked.connect(browse)
        horizontal.addWidget(button)
        form.addRow(tr(label), row)
    layout.addLayout(form)
    status = W.QLabel("")
    status.setWordWrap(True)
    layout.addWidget(status)
    buttons = W.QDialogButtonBox(W.QDialogButtonBox.Save | W.QDialogButtonBox.Cancel)
    forget = buttons.addButton(tr("Forget saved paths"), W.QDialogButtonBox.ResetRole)
    def clear():
        for field in fields.values():
            field.clear()
        settings().remove("xemu_firmware")
        settings().sync()
        status.setText(tr("Saved paths removed. Your files were not deleted."))
    forget.clicked.connect(clear)
    def save():
        try:
            profile = Firmware(**{key: field.text().strip() for key, field in fields.items()}).validated()
        except ValueError as exc:
            status.setText(str(exc))
            return
        store = settings()
        for key in fields:
            store.setValue("xemu_firmware/" + key, getattr(profile, key))
        store.sync()
        if store.status() != QtCore.QSettings.NoError:
            status.setText(tr("Could not save local settings."))
            return
        dialog.accept()
    buttons.accepted.connect(save)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)
    return dialog.exec() == W.QDialog.Accepted


def require_firmware(parent):
    try:
        return current_firmware().validated()
    except ValueError:
        if configure_firmware(parent):
            return current_firmware().validated()
        return None
