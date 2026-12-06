"""Shared local-only firmware settings for guided and advanced tests."""
from PySide6 import QtCore, QtWidgets as W
from .localization import tr
from .xemu_firmware import Firmware
from . import xemu_hdd


class HDDWorker(QtCore.QThread):
    progress = QtCore.Signal(int, int)
    ready = QtCore.Signal(str)
    failed = QtCore.Signal(str)

    def run(self):
        try:
            self.ready.emit(xemu_hdd.ensure(progress=self.progress.emit, stopped=self.isInterruptionRequested))
        except Exception as exc:
            self.failed.emit(str(exc))


def settings():
    return QtCore.QSettings("xbetune", "xbetune")


def custom_firmware():
    store = settings()
    values = {key: str(store.value("xemu_firmware/" + key, "") or "") for key in ("mcpx", "bios", "hdd", "eeprom")}
    values["hdd"] = values["hdd"] or xemu_hdd.cached()
    return Firmware(**values)


def firmware_mode():
    return "custom" if settings().value("xemu_firmware/mode","automatic")=="custom" else "automatic"

def current_firmware():
    if firmware_mode()=="automatic":
        from .managed_xemu import cached_firmware
        found=cached_firmware()
        if found:return found
    return custom_firmware()


class SetupDialog(W.QDialog):
    worker = None

    def reject(self):
        if self.worker is not None and self.worker.isRunning():
            self.worker.requestInterruption()
            return
        super().reject()

    def closeEvent(self, event):
        if self.worker is not None and self.worker.isRunning():
            self.worker.requestInterruption()
            event.ignore()
        else:
            super().closeEvent(event)


def configure_custom_firmware(parent):
    dialog = SetupDialog(parent)
    dialog.setWindowTitle(tr("xemu testing setup"))
    dialog.resize(650, 300)
    layout = W.QVBoxLayout(dialog)
    note = W.QLabel(tr("Supply your own Xbox MCPX boot ROM and flash BIOS, as required by xemu. "
                       "XBETune supplies the test HDD automatically. A custom EEPROM is optional: XBETune asks xemu to generate one if needed, then enables 480p and 720p on its private NTSC test copy. "
                       "Files stay on your computer; nothing is uploaded or included in reports. "
                       "Real Xbox debugging does not need these files."))
    note.setWordWrap(True)
    layout.addWidget(note)
    link = W.QLabel('<a href="https://xemu.app/docs/getting-started/">xemu required files and setup guide</a>')
    link.setOpenExternalLinks(True)
    layout.addWidget(link)
    disk_link = W.QLabel('<a href="https://github.com/xemu-project/xemu-hdd-image/releases">Copyright-Free Xbox HDD Image</a> — xemu project / Matt Borgerson and contributors. Automatically installed and reused by XBETune.')
    disk_link.setWordWrap(True)
    disk_link.setOpenExternalLinks(True)
    layout.addWidget(disk_link)
    form = W.QFormLayout()
    fields = {}
    current = custom_firmware()
    for key, label, filters in (
        ("mcpx", "MCPX boot ROM (required)", "ROM files (*.bin *.rom);;All files (*)"),
        ("bios", "Flash BIOS (required)", "BIOS files (*.bin *.rom);;All files (*)"),
        ("hdd", "Custom HDD (optional)", "Disk images (*.qcow2 *.img *.vhd);;All files (*)"),
        ("eeprom", "Custom NTSC EEPROM (optional)", "EEPROM files (*.bin);;All files (*)"),
    ):
        row = W.QWidget()
        horizontal = W.QHBoxLayout(row)
        horizontal.setContentsMargins(0, 0, 0, 0)
        edit = W.QLineEdit("" if key == "hdd" and getattr(current, key) == xemu_hdd.cached() else getattr(current, key))
        if key == "hdd":
            edit.setPlaceholderText(tr("Automatic: XBETune-managed test HDD"))
        if key == "eeprom":edit.setPlaceholderText(tr("Automatic: HD-enabled private test EEPROM"))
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
    worker = None
    bar = W.QProgressBar()
    bar.hide()
    layout.addWidget(bar)
    pending = None
    downloaded = None

    def commit(profile, custom_hdd):
        try:
            profile = profile.validated()
        except ValueError as exc:
            status.setText(str(exc))
            return
        store = settings()
        for key in fields:
            store.setValue("xemu_firmware/" + key, custom_hdd if key == "hdd" else getattr(profile, key))
        store.setValue("xemu_firmware/mode","custom")
        store.sync()
        if store.status() != QtCore.QSettings.NoError:
            status.setText(tr("Could not save local settings."))
            return
        dialog.accept()
    def completed(path):
        nonlocal downloaded
        downloaded = path

    def failed(message):
        status.setText(tr("Could not prepare the automatic test HDD: ") + message)

    def finished():
        buttons.setEnabled(True)
        bar.hide()
        if downloaded and pending is not None:
            commit(Firmware(pending.mcpx, pending.bios, downloaded, pending.eeprom), "")

    def save():
        nonlocal worker, pending, downloaded
        downloaded = None
        values = {key: field.text().strip() for key, field in fields.items()}
        custom = values["hdd"]
        disk = custom or xemu_hdd.cached()
        if disk:
            commit(Firmware(values["mcpx"], values["bios"], disk, values["eeprom"]), custom)
            return
        # Validate private inputs before starting any download, using the BIOS
        # only as a temporary distinct HDD placeholder is not necessary.
        from pathlib import Path
        try:
            for key, sizes in (("mcpx", (512,)), ("bios", (262144,524288,1048576)), ("eeprom", (256,))):
                if key == "eeprom" and not values[key]:
                    continue
                path = Path(values[key])
                if not values[key] or not path.is_file() or path.stat().st_size not in sizes:
                    raise ValueError("Select a valid " + key.upper() + " file first.")
        except (OSError, ValueError) as exc:
            status.setText(str(exc))
            return
        pending = Firmware(**values)
        buttons.setEnabled(False)
        bar.show()
        status.setText(tr("Preparing the official test HDD automatically…"))
        worker = HDDWorker(dialog)
        dialog.worker = worker
        def progress(done, total):
            bar.setRange(0, total)
            bar.setValue(done)
        worker.progress.connect(progress)
        worker.ready.connect(completed)
        worker.failed.connect(failed)
        worker.finished.connect(finished)
        worker.start()

    def reject():
        if worker is not None and worker.isRunning():
            worker.requestInterruption()
            return
        dialog.reject()

    buttons.accepted.connect(save)
    buttons.rejected.connect(reject)
    layout.addWidget(buttons)
    return dialog.exec() == W.QDialog.Accepted



class ManagedWorker(QtCore.QThread):
    status=QtCore.Signal(str)
    ready=QtCore.Signal(object)
    failed=QtCore.Signal(str)
    def __init__(self,parent=None,all_tools=False):
        super().__init__(parent);self.all_tools=all_tools
    def run(self):
        from .managed_xemu import managed_firmware
        try:
            if self.all_tools:
                from .tool_manager_ui import configured
                from . import tool_manager as tm
                for key in tm.TOOLS:
                    if self.isInterruptionRequested():raise ValueError("Cancelled")
                    if not configured(key):
                        tm.ensure(key,lambda n,total:self.status.emit(key+": "+str(n*100//max(1,total))+"%"),stopped=self.isInterruptionRequested,stage=self.status.emit)
            self.ready.emit(managed_firmware(progress=self.status.emit,stopped=self.isInterruptionRequested))
        except Exception as exc:self.failed.emit(str(exc))

def install_managed(parent,*,all_tools=False):
    from .managed_xemu import cached_firmware
    profile=cached_firmware()
    if profile and not all_tools:return profile
    d=SetupDialog(parent);d.setWindowTitle(tr("Preparing automatic xemu environment"))
    layout=W.QVBoxLayout(d)
    note=W.QLabel(tr("Downloading the official OXOS firmware and public test HDD. No MCPX or personal firmware is required. The replacement kernel is experimental; results are not physical Xbox verification."))
    note.setWordWrap(True);layout.addWidget(note)
    status=W.QLabel(tr("Preparing downloads…"));status.setWordWrap(True);layout.addWidget(status)
    bar=W.QProgressBar();bar.setRange(0,0);layout.addWidget(bar)
    cancel=W.QPushButton(tr("Cancel"));cancel.clicked.connect(d.reject);layout.addWidget(cancel)
    result=[];worker=ManagedWorker(d,all_tools=all_tools);d.worker=worker
    worker.status.connect(status.setText);worker.ready.connect(result.append)
    worker.failed.connect(status.setText)
    def finished():
        bar.hide()
        if result:d.accept()
        else:cancel.setText(tr("Close"))
    worker.finished.connect(finished);worker.start();d.exec()
    return result[0] if result else None

def configure_firmware(parent):
    d=W.QDialog(parent);d.setWindowTitle(tr("Emulator testing environment"))
    layout=W.QVBoxLayout(d)
    note=W.QLabel(tr("Automatic (experimental): XBETune downloads OXOS and a clean test HDD, generates an HD-capable EEPROM, and needs no MCPX dump. Custom firmware is available for compatibility comparisons. No games or personal firmware are downloaded."))
    note.setWordWrap(True);layout.addWidget(note)
    link=W.QLabel('<a href="https://github.com/kooscode/oxos/releases/tag/v0.6.6">OXOS v0.6.6 — GPL-2.0 and upstream notices</a>');link.setOpenExternalLinks(True);layout.addWidget(link)
    auto=W.QPushButton(tr("Download and prepare automatic environment"))
    custom=W.QPushButton(tr("Use my own BIOS and MCPX…"))
    layout.addWidget(auto);layout.addWidget(custom)
    def use_auto():
        if install_managed(d,all_tools=True):
            settings().setValue("xemu_firmware/mode","automatic");d.accept()
    def use_custom():
        if configure_custom_firmware(d):d.accept()
    auto.clicked.connect(use_auto);custom.clicked.connect(use_custom)
    return d.exec()==W.QDialog.Accepted

def require_firmware(parent):
    if firmware_mode()=="automatic":
        profile=install_managed(parent)
        if profile:return profile.validated()
        # A managed download failure must not silently force proprietary inputs.
        answer=W.QMessageBox.question(parent,tr("Managed environment unavailable"),tr("Try your own compatible BIOS and MCPX instead?"))
        if answer!=W.QMessageBox.Yes:return None
    try:
        profile=custom_firmware().validated()
        return profile
    except ValueError:
        if configure_custom_firmware(parent):return custom_firmware().validated()
        return None
