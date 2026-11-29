"""Whole-game inventory is discoverable and usable without opening technical tools."""
import os
os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
import pytest
pytest.importorskip('PySide6')
from PySide6 import QtWidgets as W
from xbetune.game_coverage_ui import GameCoverageDialog
from xbetune.test_lab_ui import TestLabTab


@pytest.fixture(scope='module')
def app():
    return W.QApplication.instance() or W.QApplication([])


def test_lab_has_clear_coverage_action(app):
    lab=TestLabTab()
    assert lab.coverage_btn.text().startswith('Game coverage')
    assert 'unattended' in lab.coverage_btn.text().lower()
    lab.close()


def test_coverage_dialog_lists_all_and_does_not_claim_native(app):
    dialog=GameCoverageDialog()
    assert not dialog.single_button.isEnabled()
    dialog._result({'schema':'xbetune-game-coverage-v1',
                    'source':'folder','source_kind':'folder',
                    'executables':[{'path':'default.xbe','boot_method':'standard_disc_boot',
                                    'references':[{'text':'D:\\game.xbe','target':'game.xbe',
                                                   'state':'present'}]},
                                   {'path':'game.xbe','boot_method':'alternate_entry_requires_boot_variant',
                                    'references':[]}],
                    'summary':['2 XBEs found'], 'missing_targets':[]})
    assert dialog.table.topLevelItemCount()==2
    assert dialog.table.topLevelItem(1).text(0)=='game.xbe'
    assert 'native 720p' not in dialog.status.text().lower()
    dialog._result({'schema':'xbetune-game-suite-v1','coverage':dialog.coverage,
                    'tests':[{'xbe':'default.xbe','status':'attempted',
                              'telemetry':{'state':'target_sized_surface_observed'}},
                             {'xbe':'game.xbe','status':'inconclusive_setup_error'}],
                    'tested_count':1,'native_720p_verified':False})
    assert dialog.table.topLevelItem(0).text(3)=='target_sized_surface_observed'
    assert 'not proven' in dialog.status.text().lower()
    dialog.close()
