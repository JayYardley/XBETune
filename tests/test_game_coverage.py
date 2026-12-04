"""Full-game XBE inventory: a filename reference is not a verified launch call."""
from pathlib import Path
from types import SimpleNamespace
import pytest
from tests.synth import build
from xbetune import game_coverage as g


def _tree(root):
    root.mkdir()
    exe = bytearray(build())
    exe[0x2140:0x2140+12] = b'D:\\menu.xbe\0'
    exe[0x2190:0x2190+22] = 'levels/finale.xbe'.encode('utf-16le') + b'\0\0'
    (root/'default.xbe').write_bytes(exe)
    (root/'menu.xbe').write_bytes(build())
    (root/'levels').mkdir()
    (root/'levels'/'finale.xbe').write_bytes(build())
    (root/'levels'/'textures.map').write_bytes(b'content')
    return root


def test_all_xbes_and_ascii_utf16_edges(tmp_path):
    report=g.scan_game_folder(_tree(tmp_path/'game'))
    assert len(report.executables)==3
    assert [x.path for x in report.executables]==['default.xbe','levels/finale.xbe','menu.xbe']
    root=report.executables[0]
    assert root.valid and root.boot_method=='standard_disc_boot'
    assert any(ref.target=='menu.xbe' and ref.state=='present' for ref in root.references)
    assert any(ref.target=='levels/finale.xbe' and ref.encoding=='utf16le' for ref in root.references)
    assert all(x.boot_method=='alternate_entry_requires_boot_variant' for x in report.executables[1:])
    assert not report.missing_targets
    assert 'not proven' in ' '.join(report.summary).lower() or 'not proven' in report.summary[2].lower()


def test_missing_and_ambiguous_targets(tmp_path):
    root=_tree(tmp_path/'game')
    (root/'menu.xbe').unlink()
    rep=g.scan_game_folder(root)
    assert any('menu.xbe' in s for s in rep.missing_targets)
    assert any(r.state=='missing_or_external' for r in rep.executables[0].references)
    root.joinpath('another').mkdir()
    root.joinpath('another','finale.xbe').write_bytes(build())
    assert g._resolve_ref('default.xbe','finale.xbe',
                          {'levels/finale.xbe':'levels/finale.xbe',
                           'another/finale.xbe':'another/finale.xbe'}) == (None,'ambiguous_multiple_matches')


def test_invalid_xbe_retained_for_reporting(tmp_path):
    root=_tree(tmp_path/'game')
    (root/'broken.xbe').write_bytes(b'not really xbox')
    report=g.scan_game_folder(root)
    assert len(report.executables)==4
    invalid=next(x for x in report.executables if x.path=='broken.xbe')
    assert not invalid.valid and invalid.boot_method=='not_testable'


def test_symlink_and_no_executables(tmp_path):
    root=_tree(tmp_path/'game')
    other=tmp_path/'external'
    other.write_bytes(b'secret')
    try:
        (root/'linked.bin').symlink_to(other)
    except (OSError,NotImplementedError):
        pytest.skip('Symlink creation unsupported')
    with pytest.raises(g.GameSourceError,match='symlink'):
        g.scan_game_folder(root)
    with pytest.raises(g.GameSourceError,match='symlink'):
        with g.staged_game(root):
            pass
    empty=tmp_path/'empty';empty.mkdir()
    with pytest.raises(g.GameSourceError,match='No XBE'):
        g.scan_game_folder(empty)


def test_iso_import_extracts_then_scans(monkeypatch,tmp_path):
    disc=tmp_path/'game.iso';disc.write_bytes(b'ISO')
    packer=tmp_path/'xdvdfs';packer.write_bytes(b'fake')
    calls=[]
    def fake(argv,**kw):
        calls.append(argv)
        root=Path(argv[-1]);_tree(root)
    monkeypatch.setattr(g,'_run',fake)
    report=g.inventory_game(disc,xdvdfs=str(packer))
    assert report.source_kind=='disc_image'
    assert len(report.executables)==3
    assert calls and calls[0][1]=='unpack'


def test_cci_requires_converter_and_converts_safely(monkeypatch,tmp_path):
    disc=tmp_path/'game.cci';disc.write_bytes(b'CCI')
    extractor=tmp_path/'xdvdfs';extractor.write_bytes(b'fake')
    converter=tmp_path/'xverter';converter.write_bytes(b'fake')
    with pytest.raises(g.GameSourceError,match='required image tool'):
        g.inventory_game(disc,xdvdfs=str(extractor))
    calls=[]
    def fake(argv,**kw):
        calls.append(argv)
        if 'convert' in argv:
            Path(argv[-1]).write_bytes(b'ISO' * 3000)
        else:
            _tree(Path(argv[-1]))
    monkeypatch.setattr(g,'_run',fake)
    result=g.inventory_game(disc,xdvdfs=str(extractor),cci_converter=str(converter))
    assert result.source_kind=='cci'
    assert [a[1] for a in calls]==['convert','unpack']


def test_report_is_exclusive(tmp_path):
    report=g.scan_game_folder(_tree(tmp_path/'game'))
    p=tmp_path/'coverage.json'
    g.save_coverage(report,p)
    assert 'schema' in p.read_text()
    with pytest.raises(FileExistsError):
        g.save_coverage(report,p)


def test_push_literal_and_nearby_call_raises_only_heuristic_confidence(tmp_path):
    from struct import pack
    root=_tree(tmp_path/'game')
    original=bytearray((root/'default.xbe').read_bytes())
    # rdata offset 0x2140 corresponds to VA 0x12140 in synthetic XBE.
    original[0x1100:0x1100+10]=b'\x68'+pack('<I',0x12140)+b'\xe8\x00\x00\x00\x00'
    (root/'default.xbe').write_bytes(original)
    report=g.scan_game_folder(root)
    ref=next(r for r in report.executables[0].references if 'menu.xbe' in r.text)
    assert ref.possible_callsite_va=='0x00011100'
    assert ref.confidence=='possible_argument_near_call_not_verified'
    assert not getattr(ref,'verified_launch',False)


def test_indexed_launch_table_with_interleaved_sentinel():
    import struct
    from xbetune.xbe import Xbe
    raw=bytearray(build())
    for off,text in ((0x2200,b'D:\\BOND.XBE\x00'),(0x2220,b'D:\\DRIVING.XBE\x00'),
                     (0x2240,b'LOADER PRESENT\x00'),(0x2260,b'D:\\DEFAULT.XBE\x00')):
        raw[off:off+len(text)]=text
    struct.pack_into('<4I',raw,0x2280,0x12200,0x12220,0x12240,0x12260)
    code=b'\x8b\x1c\xb5'+struct.pack('<I',0x12280)+b'\x90'*24+b'\x53\xe8\x00\x00\x00\x00'
    raw[0x1d00:0x1d00+len(code)]=code
    refs=g.executable_references(Xbe(bytes(raw)))
    assert {r.text for r in refs if r.confidence=='possible_indexed_path_table_near_call_not_verified'}=={'D:\\BOND.XBE','D:\\DRIVING.XBE','D:\\DEFAULT.XBE'}
    assert all(r.possible_callsite_va=='0x00011D00' for r in refs if r.confidence.startswith('possible_indexed'))
    raw[0x1d00:0x1d00+len(code)]=bytes(len(code))
    assert not any(r.confidence.startswith('possible_indexed') for r in g.executable_references(Xbe(bytes(raw))))


def test_disc_root_paths_do_not_select_nested_same_name():
    paths={'default.xbe':'default.xbe','demos/default.xbe':'Demos/default.xbe'}
    assert g._resolve_ref('Demos/launcher.xbe',r'D:\default.xbe',paths)==('default.xbe','present')
    assert g._resolve_ref('Demos/launcher.xbe','default.xbe',paths)==('Demos/default.xbe','present')
    assert g._resolve_ref('Demos/launcher.xbe',r'D:\default.xbe',{'demos/default.xbe':'Demos/default.xbe'})==(None,'missing_or_external')
    assert g._resolve_ref('Demos/launcher.xbe',r'E:\default.xbe',paths)==(None,'missing_or_external')


def test_native_launch_page_semicolon_paths():
    paths={"engine/game.xbe":"Engine/game.xbe","extras/demos/game.xbe":"Extras/Demos/game.xbe"}
    assert g._resolve_ref("default.xbe",r"\Device\CdRom0;Engine\game.xbe",paths)==("Engine/game.xbe","present")
    assert g._resolve_ref("Engine/game.xbe",r"\Device\CdRom0\Extras\Demos;game.xbe",paths)==("Extras/Demos/game.xbe","present")
    assert g._resolve_ref("default.xbe",r"\Device\CdRom0;missing\game.xbe",paths)==(None,"missing_or_external")
