from hashlib import sha256
from pathlib import Path
from tests.synth import build
from xbetune import game_suite as suite
from xbetune import game_coverage as coverage


def _folder(tmp_path):
    root=tmp_path/'game';root.mkdir()
    a=bytearray(build());a[0x2240:0x2240+len(b'menus\\credits.xbe\0')]=b'menus\\credits.xbe\0'
    (root/'default.xbe').write_bytes(a)
    (root/'menus').mkdir()
    (root/'menus'/'credits.xbe').write_bytes(build()+b'credits')
    (root/'readme.dat').write_bytes(b'game files')
    return root


def test_tests_every_game_xbe_without_changing_source(tmp_path,monkeypatch):
    root=_folder(tmp_path)
    packer=tmp_path/'xdvdfs'; packer.write_bytes(b'fake')
    before={p.relative_to(root):p.read_bytes() for p in root.rglob('*') if p.is_file()}
    packages=[]
    def mock_external(argv,*args,**kwargs):
        if argv[1]=='pack':
            source=Path(argv[2]);packages.append((source.joinpath('default.xbe').read_bytes(),
                                                  source.joinpath('readme.dat').read_bytes()))
            Path(argv[3]).write_bytes(b'ISOFAKE'+b'\0'*4096)
        elif argv[1]=='copy-out':
            Path(argv[4]).write_bytes(packages[-1][0])
    monkeypatch.setattr(suite,'_external',mock_external)
    monkeypatch.setattr(suite,'run_unattended_xemu',lambda *args,**kwargs:{'state':'no_nv2a_surface_events','native_720p_verified':False})
    report=suite.run_game_suite(root,xemu=packer,xdvdfs=str(packer),seconds=1,
                                output_report=tmp_path/'report.json')
    assert report['tested_count']==2
    assert report['all_entries_accounted_for']
    assert report['native_720p_verified'] is False
    assert all(x['media_hash_verified'] for x in report['tests'])
    assert [p[1] for p in packages]==[b'game files',b'game files']
    assert packages[0][0]!=packages[1][0]
    assert report['tests'][1]['boot_context']=='temporary_root_default_substitution'
    assert any('menus/credits.xbe' in str(ref.get('target','')) for ref in report['coverage']['executables'][0]['references'])
    assert before=={p.relative_to(root):p.read_bytes() for p in root.rglob('*') if p.is_file()}


def test_report_never_marks_bad_disc_as_success(tmp_path,monkeypatch):
    root=_folder(tmp_path)
    packer=tmp_path/'xdvdfs';packer.write_bytes(b'fake')
    def mock_external(argv,*args,**kwargs):
        if argv[1]=='pack':Path(argv[3]).write_bytes(b'ISOFAKE'+b'\0'*4096)
        elif argv[1]=='copy-out':Path(argv[4]).write_bytes(b'not the intended xbe')
    monkeypatch.setattr(suite,'_external',mock_external)
    monkeypatch.setattr(suite,'run_unattended_xemu',lambda *args,**kwargs: (_ for _ in ()).throw(AssertionError('should not run')))
    rep=suite.run_game_suite(root,xemu=packer,xdvdfs=str(packer),seconds=1)
    assert rep['tested_count']==0
    assert all(e['status']=='inconclusive_setup_error' for e in rep['tests'])
    assert not rep['native_720p_verified']


def test_cancellation_is_reported(tmp_path,monkeypatch):
    root=_folder(tmp_path)
    packer=tmp_path/'xdvdfs';packer.write_bytes(b'fake')
    rep=suite.run_game_suite(root,xemu=packer,xdvdfs=str(packer),cancel=lambda:True)
    assert rep['tested_count']==0 and not rep['all_entries_accounted_for']
    assert rep['tests'][0]['status']=='cancelled'
