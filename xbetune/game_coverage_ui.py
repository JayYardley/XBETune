"""User-friendly whole-game XBE coverage and unattended NV2A observations.

A game disc can contain several executables; none is silently excluded from
coverage. Unexpected emulator exits and missing GPU traces are INCONCLUSIVE.
"""
from __future__ import annotations

from pathlib import Path
import shutil
from threading import Event

from PySide6 import QtCore, QtWidgets as W

from .game_coverage import GameSourceError, inventory_game
from .game_suite import run_game_suite
from .xemu_telemetry import run_unattended_xemu


class CoverageWorker(QtCore.QThread):
    progress = QtCore.Signal(str, int, int)
    succeeded = QtCore.Signal(object)
    failed = QtCore.Signal(str)

    def __init__(self, mode, *, source, xdvdfs=None, converter=None,
                 xemu=None, seconds=25, report=None, headless=True, parent=None, firmware=None):
        super().__init__(parent)
        self.mode, self.source, self.xdvdfs = mode, source, xdvdfs
        self.converter, self.xemu, self.seconds = converter, xemu, seconds
        self.report, self.headless = report, headless
        self.firmware=firmware
        self.cancel_event = Event()

    def run(self):
        try:
            if self.mode == 'scan':
                out=inventory_game(self.source, xdvdfs=self.xdvdfs,
                                   cci_converter=self.converter).to_json()
            elif self.mode == 'all':
                out=run_game_suite(self.source, xemu=self.xemu, xdvdfs=self.xdvdfs,
                                   cci_converter=self.converter, seconds=self.seconds,
                                   output_report=self.report, headless=self.headless,
                                   progress=self.progress.emit,
                                   cancel=self.cancel_event.is_set, firmware=self.firmware)
            else:
                out=run_unattended_xemu(self.xemu,self.source,seconds=self.seconds,
                                        headless=self.headless,xdvdfs=self.xdvdfs,
                                        output_dir=str(self.report) if self.report else None, firmware=self.firmware)
            self.succeeded.emit(out)
        except Exception as exc:
            self.failed.emit(str(exc))


class GameCoverageDialog(W.QDialog):
    """Scan full media and attempt all XBEs, retaining uncertain observations."""
    __test__=False

    def __init__(self, parent=None, *, default_folder=None, last_iso=None):
        super().__init__(parent)
        self.setWindowTitle('Game coverage & unattended xemu checks')
        self.resize(920,650)
        self.source = str(default_folder or '')
        self.last_iso = str(last_iso or '')
        self.worker = None
        self.coverage = None
        self._suite = None
        layout = W.QVBoxLayout(self)
        layout.setContentsMargins(20,18,20,18)
        layout.setSpacing(12)
        title=W.QLabel('Test the whole game, not just default.xbe')
        title.setObjectName('heading')
        layout.addWidget(title)
        description=W.QLabel('Find every XBE and possible executable-to-executable references, including missing files. '
                             'Run isolated smoke checks and collect NV2A render-surface traces without editing your game. '
                             'These observations do not independently prove native 720p.')
        description.setWordWrap(True)
        layout.addWidget(description)
        pick=W.QHBoxLayout()
        self.source_label=W.QLineEdit(self.source)
        self.source_label.setReadOnly(True)
        self.source_label.setPlaceholderText('Choose an extracted game folder, ISO/XISO, or CCI')
        pick.addWidget(self.source_label,1)
        folder_btn=W.QPushButton('Game folder…')
        folder_btn.clicked.connect(self.choose_folder)
        pick.addWidget(folder_btn)
        disc_btn=W.QPushButton('ISO / CCI…')
        disc_btn.clicked.connect(self.choose_disc)
        pick.addWidget(disc_btn)
        layout.addLayout(pick)
        tools=W.QHBoxLayout()
        self.duration=W.QSpinBox()
        self.duration.setRange(5,180)
        self.duration.setValue(25)
        self.duration.setSuffix(' sec / XBE')
        tools.addWidget(W.QLabel('Sampling'))
        tools.addWidget(self.duration)
        self.headless=W.QCheckBox('Display-less xemu (experimental)')
        self.headless.setChecked(False)
        from .xemu_firmware_ui import configure_firmware
        setup=W.QPushButton("xemu testing setup…");setup.clicked.connect(lambda:configure_firmware(self));tools.addWidget(setup)
        self.headless.setToolTip('Uses -display none. Some xemu builds will not produce GPU traces in this mode; '
                                 'an empty result is inconclusive, not a game failure.')
        tools.addWidget(self.headless)
        tools.addStretch(1)
        layout.addLayout(tools)
        buttons=W.QHBoxLayout()
        self.scan_button=W.QPushButton('1. Find all game XBEs')
        self.scan_button.setObjectName('primaryButton')
        self.scan_button.clicked.connect(self.scan)
        buttons.addWidget(self.scan_button)
        self.test_button=W.QPushButton('2. Test every XBE in xemu')
        self.test_button.clicked.connect(self.test_all)
        buttons.addWidget(self.test_button)
        self.single_button=W.QPushButton('Trace current test disc')
        self.single_button.clicked.connect(self.test_single)
        self.single_button.setEnabled(bool(self.last_iso and Path(self.last_iso).is_file()))
        buttons.addWidget(self.single_button)
        self.stop_button=W.QPushButton('Stop after current test')
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop)
        buttons.addWidget(self.stop_button)
        layout.addLayout(buttons)
        self.table=W.QTreeWidget()
        self.table.setAlternatingRowColors(True)
        self.table.setRootIsDecorated(False)
        self.table.setColumnCount(4)
        self.table.setHeaderLabels(['Executable', 'Boot context', 'References', 'xemu observation'])
        self.table.header().setStretchLastSection(True)
        self.table.setMinimumHeight(220)
        layout.addWidget(self.table,1)
        self.summary=W.QPlainTextEdit()
        self.summary.setReadOnly(True)
        self.summary.setMaximumHeight(128)
        self.summary.setPlaceholderText('Inventory and limits will appear here.')
        layout.addWidget(self.summary)
        self.status=W.QLabel('Choose a complete game source. Standalone XBEs may be missing required assets.')
        self.status.setWordWrap(True)
        self.status.setObjectName('mutedText')
        layout.addWidget(self.status)
        close=W.QPushButton('Close')
        close.clicked.connect(self.accept)
        layout.addWidget(close,alignment=QtCore.Qt.AlignRight)

    def choose_folder(self):
        picked=W.QFileDialog.getExistingDirectory(self,'Select complete extracted Xbox game',
                                                    self.source if Path(self.source).is_dir() else '')
        if picked:
            self.source=picked
            self.source_label.setText(picked)
            self.coverage=None
            self.table.clear()

    def choose_disc(self):
        picked,_=W.QFileDialog.getOpenFileName(
            self,'Select complete Xbox disc or compressed game image','',
            'Xbox images (*.iso *.xiso *.cci)')
        if picked:
            self.source=picked
            self.source_label.setText(picked)
            self.coverage=None
            self.table.clear()

    def _tool(self, key, choices, required=True):
        settings=QtCore.QSettings('xbetune','xbetune')
        tool=str(settings.value(key,'') or '')
        if tool and Path(tool).is_file() and Path(tool).stem.casefold() in choices:
            return tool
        for binary in choices:
            found=shutil.which(binary)
            if found:
                return found
        if not required:
            return None
        picked,_=W.QFileDialog.getOpenFileName(self,
                   'Locate '+('/'.join(choices))+' executable', '', 'Executables (*.exe *);;All files (*)')
        if picked:
            settings.setValue(key,picked)
            return picked
        return None

    def _tools(self, *, want_xemu=False):
        if not self.source or not Path(self.source).exists():
            self.status.setText('Choose an existing whole-game folder or image first.')
            return None
        needed=Path(self.source).is_file()
        xdvdfs=self._tool('xiso_packer',('xdvdfs','xdvdfs-cli'),required=needed or want_xemu)
        if (needed or want_xemu) and not xdvdfs:
            return None
        converter=None
        if Path(self.source).suffix.casefold()=='.cci':
            converter=self._tool('cci_converter',('xverter',))
            if not converter:return None
        xemu=self._tool('xemu_path',('xemu',)) if want_xemu else None
        if want_xemu and not xemu:return None
        firmware=None
        if want_xemu:
            from .xemu_firmware_ui import require_firmware
            firmware=require_firmware(self)
            if firmware is None:return None
        return {'xdvdfs':xdvdfs,'converter':converter,'xemu':xemu,'firmware':firmware}

    def _start(self, mode, *, source, tools, report=None):
        if self.worker is not None and self.worker.isRunning():
            return
        self.worker=CoverageWorker(mode,source=source, xdvdfs=tools.get('xdvdfs'),
                                   converter=tools.get('converter'),xemu=tools.get('xemu'),
                                   seconds=self.duration.value(),report=report,
                                   headless=self.headless.isChecked(),parent=self,firmware=tools.get("firmware"))
        self.scan_button.setEnabled(False)
        self.test_button.setEnabled(False)
        self.single_button.setEnabled(False)
        self.stop_button.setEnabled(mode=='all')
        self.worker.progress.connect(self._progress)
        self.worker.succeeded.connect(self._result)
        self.worker.failed.connect(self._failed)
        self.worker.finished.connect(self._finished)
        self.status.setText('Working: original game files will not be changed.')
        self.worker.start()

    def scan(self):
        tools=self._tools()
        if tools:self._start('scan',source=self.source,tools=tools)

    def test_all(self):
        tools=self._tools(want_xemu=True)
        if not tools:return
        answer=W.QMessageBox.question(self,'Test every executable?',
            'This can be slow and requires free disk space for temporary complete-game copies and ISOs. '
            'Each XBE will be attempted separately with all game assets present. '\
            '\n\nAlternate executables will temporarily replace default.xbe inside their own test image; '
            'this does not reproduce the original launcher state. Missing GPU traces are INCONCLUSIVE, '
            'not failed 720p. The source game will not be changed.',
            W.QMessageBox.Yes | W.QMessageBox.No,W.QMessageBox.No)
        if answer != W.QMessageBox.Yes:return
        name,_=W.QFileDialog.getSaveFileName(self,'Save game-wide test report',
            str(Path.home()/'xbetune-game-suite.json'),'JSON reports (*.json)')
        if not name:return
        self._start('all',source=self.source,tools=tools,report=name)

    def test_single(self):
        if not self.last_iso or not Path(self.last_iso).is_file():
            self.status.setText('No Test Lab XISO exists yet.')
            return
        xemu=self._tool('xemu_path',('xemu',))
        if not xemu:return
        folder=W.QFileDialog.getExistingDirectory(self,'Save xemu observation in folder',str(Path.home()))
        if not folder:return
        from .xemu_firmware_ui import require_firmware
        firmware=require_firmware(self)
        if firmware is None:return
        self._start('single',source=self.last_iso, tools={'xemu':xemu,'firmware':firmware},report=folder)

    def stop(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel_event.set()
            self.status.setText('Stop requested. Current XISO creation or xemu run will finish first.')

    def _progress(self,stage,index,total):
        self.status.setText(f'{stage} · {index}/{total}')

    def _result(self,result):
        if result.get('schema')=='xbetune-game-suite-v1':
            self._suite=result
            self.coverage=result['coverage']
            test_by_path={x['xbe']:x for x in result['tests']}
            self._render(test_by_path)
            self.status.setText(f"Finished {result['tested_count']} attempted checks; native 720p is not proven. "
                                f"Report saved: {result.get('report_path','unspecified')}")
        elif result.get('schema')=='xbetune-game-coverage-v1':
            self.coverage=result
            self._render({})
            self.status.setText(f"Found {len(result['executables'])} XBEs. "
                                'Review missing files before running all entries.')
        else:
            self.summary.setPlainText(str(result.get('state'))+'\n'+str(result.get('warning')))
            self.status.setText('GPU observation recorded. Native-resolution proof remains unavailable.')

    def _render(self,tests):
        self.table.clear()
        for x in self.coverage['executables']:
            references=x.get('references',[])
            refs=f"{sum(r.get('state','').startswith('present') for r in references)} present / "\
                 f"{len(references)} references"
            t=tests.get(x['path'],{})
            gpu=t.get('telemetry',{}).get('state','not run')
            if t.get('status') not in ('attempted',None):gpu=t['status']
            item=W.QTreeWidgetItem([x['path'],x['boot_method'].replace('_',' '),refs,gpu])
            item.setToolTip(0,'\n'.join(f"{r['text']} -> {r.get('target') or r['state']}"
                                         for r in references) or x.get('warning',''))
            self.table.addTopLevelItem(item)
        self.table.resizeColumnToContents(0)
        self.table.resizeColumnToContents(1)
        notes=self.coverage.get('summary',[])
        if self.coverage.get('missing_targets'):
            notes+=['Unresolved references:']+self.coverage['missing_targets'][:35]
        if tests:
            notes+=['Test entries attempted: '+str(sum(x.get('status')=='attempted' for x in tests.values())),
                    'NV2A dimensions are not independent proof of scene rendering resolution.']
        self.summary.setPlainText('\n'.join(notes))

    def _failed(self,message):
        self.status.setText('Unable to complete this step. Original game data remains untouched.')
        W.QMessageBox.warning(self,'Game coverage failed',message)

    def _finished(self):
        self.scan_button.setEnabled(True)
        self.test_button.setEnabled(True)
        self.single_button.setEnabled(bool(self.last_iso and Path(self.last_iso).is_file()))
        self.stop_button.setEnabled(False)

    def done(self,r):
        if self.worker and self.worker.isRunning():
            W.QMessageBox.information(self,'Operation still running',
                                      'Stop after the current test before closing this window.')
            return
        super().done(r)
