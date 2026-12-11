"""Exercise novice decisions and compact layouts without a live game or connection."""
import copy
import os
import re
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
import pytest
pytest.importorskip('PySide6')
from PySide6 import QtCore as C, QtWidgets as W
from xbetune import auto_pipeline as P, auto_pipeline_ui as UI
from tests.synth import build

HW = {'environment': 'original_xbox', 'ram_mb': 64, 'cpu_mhz': 733,
      'encoder': 'Focus', 'cable': 'component', 'bios': 'stock', 'region': 'NTSC'}


def pump(app):
    for _ in range(6):
        app.processEvents()


@pytest.fixture
def window(tmp_path, monkeypatch):
    app = W.QApplication.instance() or W.QApplication([])
    local = C.QSettings(str(tmp_path / 'preferences.ini'), C.QSettings.IniFormat)
    local.setValue('language', 'en')
    monkeypatch.setattr(UI, 'settings', lambda: local)
    def no_side_effect(*args, **kwargs):
        pytest.fail('Presentation-only test started analysis, a worker, or a report')
    monkeypatch.setattr(UI.AutomaticWindow, 'start_worker', no_side_effect)
    monkeypatch.setattr(UI.AutomaticWindow, 'begin_analysis', no_side_effect)
    monkeypatch.setattr(UI.AutomaticWindow, 'advance', no_side_effect)
    monkeypatch.setattr(P, 'report', no_side_effect)
    source = tmp_path / 'original' / 'default.xbe'
    source.parent.mkdir()
    source.write_bytes(build())
    folder, session = P.create(tmp_path / 'sessions', source, HW)
    w = UI.AutomaticWindow(str(tmp_path / 'kb.json'), resume=False,
        root=tmp_path / 'sessions', report_dir=tmp_path / 'reports')
    w.folder, w.session = folder, session
    yield app, w
    w.session = None
    w.close()
    w.deleteLater()
    pump(app)


def ready(w):
    s = w.session
    s.update(phase='test', history=[{'key': 'baseline', 'outcome': 'works',
        'sha256': s['source_sha256'], 'evidence': 'assumed_working'}], reports=[])
    s['current'] = {'directory': 'test-ui', 'key': 'hd:ui-test', 'sha256': 'b' * 64,
        'incremental': True, 'game_folder': 'game', 'media_pending': False,
        'disc': '', 'title': 'Experimental test', 'configuration_path': 'default.xbe'}
    return s


def evidence_state(w):
    return copy.deepcopy({key: w.session.get(key) for key in
        ('phase', 'current', 'history', 'reports', 'hardware_diagnostic_reviewed', 'hardware_manual_observation')})


def test_finish_later_preserves_the_exact_pending_test(window):
    app, w = window
    ready(w)
    w.render()
    before = evidence_state(w)

    later = [b for b in w.action_host.findChildren(W.QPushButton)
             if 'later' in b.text().lower()]
    assert len(later) == 1
    assert later[0].property('result') not in ('success', 'problem')
    later[0].click()
    pump(app)
    assert evidence_state(w) == before
    assert not list(w.report_dir.glob('*.json'))


def test_hardware_not_tested_is_separate_from_failure(window, monkeypatch):
    app, w = window
    w.session['phase'] = 'prepare'
    before = evidence_state(w)
    def not_tested(parent, title, text, choices, *args):
        matches = [value for value in choices if ('not tested' in value.lower()
            or ('haven' in value.lower() and ('tested' in value.lower() or 'testing' in value.lower())))]
        assert len(matches) == 1, 'Provide one explicit not-tested choice'
        assert 'fail' not in matches[0].lower(), 'No-test must not share a failure choice'
        return matches[0], True
    monkeypatch.setattr(W.QInputDialog, 'getItem', not_tested)
    from xbetune import native_continuation as N
    monkeypatch.setattr(N, 'skip', lambda *args: pytest.fail('No-test skipped diagnostics'))
    w.report_hardware_diagnostic()
    pump(app)
    assert evidence_state(w) == before


def test_cancel_hardware_observation_writes_no_outcome(window, monkeypatch):
    app, w = window
    w.session['phase'] = 'prepare'
    before = evidence_state(w)
    monkeypatch.setattr(W.QInputDialog, 'getItem', lambda *args: ('', False))
    w.report_hardware_diagnostic()
    pump(app)
    assert evidence_state(w) == before


def test_assumed_baseline_does_not_count_as_a_saved_result(window):
    _, w = window
    ready(w)
    w.render()
    # A confirmed original may be assumed working. It has produced no report.
    assert len(w.session['history']) == 1
    assert not w.session['reports']
    counts = re.findall(r'\b\d+\b', w.status.text())
    assert counts and counts[0] == '0', w.status.text()


def test_pending_media_has_no_result_buttons(window):
    app, w = window
    s = ready(w)
    s['current'].update(media_pending=True, media_note='Game copy is incomplete.')
    w.render()
    w.show()
    pump(app)
    assert w.retry_btn.isVisible() and w.retry_btn.isEnabled()
    results = [b for b in w.action_host.findChildren(W.QPushButton)
               if b.property('result') in ('success', 'problem')]
    assert not results
    assert not any('worked' in b.text().lower() or 'report result' in b.text().lower()
                   for b in w.action_host.findChildren(W.QPushButton))


def test_delivery_readback_does_not_claim_a_companion_connection(window):
    app, w = window
    s = ready(w)
    s['current']['deployment'] = {'patched_sha256': 'b' * 64, 'files_verified': 2,
        'launch_filename': 'default.xbe', 'verification_host': '192.0.2.9'}
    s['companion_address'] = '192.0.2.9'  # Merely configured; no transport event.
    s['overlay_heartbeat'] = True  # Merely requested; no runtime evidence.
    w.render()
    w.show()
    pump(app)

    card = w.findChild(W.QFrame, 'companionCard')
    assert card is not None and card.isVisible()
    assert all(node.property('tone') not in ('success', 'active')
               for node in [card] + card.findChildren(W.QWidget))
    text = '\n'.join(label.text() for label in card.findChildren(W.QLabel)).lower()
    assert 'companion' in text
    assert any(phrase in text for phrase in ('not connected', 'not active', 'not collected',
        'no live', 'unavailable', 'not yet connected', 'not verified'))


def test_recovery_page_has_only_one_primary_next_action(window, monkeypatch):
    app, w = window
    s = ready(w)
    s.update(phase='blocked', message='This test needs another approach.')
    monkeypatch.setattr(P, 'can_resume_development', lambda s: True)
    from xbetune import combined_refinement, diagnostic_retest, allocation_reorder, reservation_retest
    monkeypatch.setattr(combined_refinement, 'eligible', lambda s: True)
    monkeypatch.setattr(diagnostic_retest, 'eligible', lambda s: True)
    monkeypatch.setattr(allocation_reorder, 'eligible', lambda s: True)
    monkeypatch.setattr(reservation_retest, 'can_recover', lambda *args: True)
    w.render()
    w.show()
    pump(app)
    primary = [b for b in w.findChildren(W.QPushButton)
        if b.isVisible() and b.isEnabled() and b.objectName() == 'primaryButton']
    assert len(primary) == 1, [b.text() for b in primary]


@pytest.mark.parametrize('large', [False, True])
def test_diagnostic_names_and_values_remain_readable(window, large):
    app, w = window
    ready(w)
    w.session['native_continuation'] = {
        'suite_status': 'partial',
        'emulator_result': {'reason': 'Capture ended before gameplay was observed.'},
        'emulator_trials': [{'kind': 'allocation_observation', 'verified_observation': False,
            'result': {'status': 'unavailable'}}],
    }
    w.clear_actions()
    w.diagnostic_results_panel()
    panel = w.action_host.findChild(W.QGroupBox)
    assert panel is not None
    if large:panel.setStyleSheet('QLabel {font-size:14pt;}')
    w.resize(640, 560)
    w.show()
    pump(app)
    assert w.scroll.horizontalScrollBar().maximum() == 0
    form = panel.layout()
    names = []
    for row in range(form.rowCount()):
        for role in (W.QFormLayout.LabelRole, W.QFormLayout.FieldRole):
            item = form.itemAt(row, role)
            label = item.widget() if item else None
            if not isinstance(label, W.QLabel):continue
            assert label.width() > 20, label.text()
            assert label.height() >= label.heightForWidth(label.width()), label.text()
            if role == W.QFormLayout.LabelRole:names.append(label.text())
    assert 'Diagnostic captures verified' in names
    assert 'Screen capture' in names


def test_action_button_preferred_width_does_not_shrink_after_wrapping(window):
    app, _ = window
    from xbetune.workflow_widgets import ActionButton
    button = ActionButton('Choose game folder…')
    try:
        button.ensurePolished()
        preferred = button.sizeHint().width()
        button.resize(120, 43)
        button.show()
        pump(app)
        # A transient narrow layout must not permanently feed its wrapped text
        # back into the next preferred-width calculation.
        assert button.sizeHint().width() == preferred
        button.resize(420, 43)
        pump(app)
        assert '\n' not in button.text()
    finally:
        button.close()
        button.deleteLater()
        pump(app)


@pytest.mark.parametrize('dark', [True, False])
@pytest.mark.parametrize('large', [False, True])
def test_compact_controls_are_reachable_without_horizontal_scroll(window, dark, large):
    app, w = window
    from xbetune.style import apply_style
    apply_style(app, dark)
    s = ready(w)
    s['reports'] = ['synthetic-report']  # Exercise all footer actions.
    w.render()
    if large:
        metrics = []
        for widget in [w] + w.findChildren(W.QWidget):
            widget.ensurePolished()
            font = widget.font()
            pt = font.pointSizeF() if font.pointSizeF() > 0 else font.pixelSize() * 72 / 96
            metrics.append((widget, pt))
        for widget, pt in metrics:
            existing = widget.styleSheet()
            rule = 'font-size: ' + str(pt + 4) + 'pt;'
            widget.setStyleSheet(existing + ('\n* {' + rule + '}' if '{' in existing else ';\n' + rule))
    w.resize(640, 560)
    w.show()
    pump(app)
    assert w.width() <= 640 and w.height() <= 560
    scroll = w.scroll
    assert scroll.viewport().height() >= 120
    assert scroll.horizontalScrollBar().maximum() == 0
    for button in w.findChildren(W.QAbstractButton):
        if not button.isVisible():
            continue
        assert button.width() + 1 >= button.minimumSizeHint().width(), button.text()
        if scroll.widget().isAncestorOf(button):
            scroll.ensureWidgetVisible(button)
            pump(app)
            position = button.mapTo(scroll.viewport(), C.QPoint(0, 0))
            assert position.x() >= 0 and position.y() >= 0, button.text()
            assert position.x() + button.width() <= scroll.viewport().width(), button.text()
            assert position.y() + button.height() <= scroll.viewport().height(), button.text()
