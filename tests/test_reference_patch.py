"""Reference archaeology tests use only generated noncommercial Xbox-like fixtures."""
from pathlib import Path
import json
import struct
import zlib
import pytest

from xbetune.xbe import Xbe
from xbetune.kb import KnowledgeBase
from xbetune.reference_patch import (ReferencePatchError, parse_jmp, parse_ini,
    study_reference, study_paths, learn_reference, related_cases)
from tests.synth import build


def _input():
    b = build()
    # A 6-byte push-ret trampoline at the start of synthetic .text targeting itself;
    # a model for understanding injected code, NOT a safe patch proposal.
    buf = b"\x68"+struct.pack("<I", 0x11000)+b"\xc3"
    keys = ("Enable720pSupport", "FieldOfView", "DebugMode")
    default_values = ((3, 1), (1, 0x428C0000), (3, 0))
    table = b"".join(struct.pack('<III', zlib.crc32(k.encode(), 0xffffffff) ^ 0xffffffff, t, v)
                     for k,(t,v) in zip(keys,default_values))
    append = table+b"D:\\example.ini\x00"+b"\x00"*128
    jmp = ("#Magic patch\nsystem=Xbox\ngame-title=Fixture\n#[-]0x1234:ABCD\n"
           "DEADBEEF\nDEADBEEF\n0x1000:"+buf.hex()+"\nAPPEND:"+append.hex()+"\n")
    ini = "Enable720pSupport=true\nFieldOfView=80\nDebugMode=false\n"
    return Xbe(b), jmp, ini


def test_parse_metadata_disabled_noop_and_append():
    x,j,i = _input()
    p = parse_jmp(j)
    assert p.metadata["game-title"] == "Fixture"
    assert p.disabled == 1
    assert [r.kind for r in p.actions] == ['search','offset','append']
    assert len(p.actions[-1].data)>100
    assert parse_ini(i)[0]['value'] is True


@pytest.mark.parametrize("raw", ["0x123:ABC", "DEADBEEF", "0x100:AA\n0x101:ZZ", "APPEND:ABC", "UNKNOWN:F00D", "ABCD\nEF"])
def test_reject_unsafe_jmp_syntax(raw):
    with pytest.raises(ReferencePatchError):
        parse_jmp(raw)


def test_detour_and_crc_linkage_and_json_roundtrip():
    x,j,ini = _input()
    r = study_reference(x,parse_jmp(j),ini)
    assert r['source']['sha256'] == x.sha256()
    assert r['reconstruction']['appended_bytes'] > 100
    assert r['reconstruction']['source_sections'] == r['reconstruction']['new_sections'] == 3
    assert r['reconstruction']['original_first30_same']
    assert len(r['detours']) == 1
    assert r['detours'][0]['source_va'] == r['detours'][0]['target_va'] == 0x11000
    assert r['detours'][0]['executable_target']
    assert r['ini']['linked_embedded_keys'] == 3
    assert r['ini']['table']['hash_algorithm'] == 'crc32-initial-ffffffff-final-ffffffff'
    assert r['ini']['options'][1]['crc_table_entry']['binary_default'] == 70.0
    assert r['ini']['options'][1]['crc_table_entry']['default_differs_from_ini']
    assert r['ini']['table']['embedded_ini_paths'][0]['path'] == r'D:\example.ini'
    assert not r['verified_in_game'] and not r['patch_applied_to_disk']
    assert json.loads(json.dumps(r)) == r


def test_search_pair_requires_unambiguous_unique_match():
    x,_,_ = _input()
    with pytest.raises(ReferencePatchError,match='matches'):
        study_reference(x,parse_jmp('0000\nFFFF\n'))
    with pytest.raises(ReferencePatchError,match='matches'):
        study_reference(x,parse_jmp('00000000\nFFFFFFFF\n'))


def test_no_overlapping_or_out_of_range_patches():
    x,_,_ = _input()
    with pytest.raises(ReferencePatchError,match='overlap'):
        study_reference(x, parse_jmp('0x1000:01020304\n0x1002:FFFF\n'))
    with pytest.raises(ReferencePatchError,match='bounds'):
        study_reference(x, parse_jmp('0x5000:90\n'))


def test_no_binary_modified_and_kb_learn_is_idempotent(tmp_path):
    x,j,ini = _input()
    original = bytes(x.data)
    r=study_reference(x,parse_jmp(j),ini)
    kb=KnowledgeBase(str(tmp_path/'xbetune-kb.json'))
    assert learn_reference(kb,r)
    assert not learn_reference(kb,r)
    assert bytes(x.data)==original
    assert kb.stats()['events'] == 1
    assert kb.confidence('abcdef','reference_patch') == 'speculative'
    assert kb.history(x.sha256())[0]['runtime_verified'] is False
    cases=related_cases(kb,x)
    assert cases and cases[0]['match'] == 'same title ID'
    kb.close()
    kb=KnowledgeBase(str(tmp_path/'xbetune-kb.json'))
    assert related_cases(kb,x)
    assert kb.integrity()['ok']
    kb.close()


def test_no_claim_from_shared_libraries(tmp_path):
    x,j,ini=_input()
    r=study_reference(x,parse_jmp(j),ini)
    kb=KnowledgeBase(str(tmp_path/'kb.json'))
    learn_reference(kb,r)
    another=Xbe(build(width=720))
    # same title, different hash still points at *case evidence*, not a portable patch
    found=related_cases(kb,another)
    assert found and found[0]['evidence']=='unverified static reference'
    kb.close()


def test_case_study_cli_without_capstone(tmp_path, capsys):
    from xbetune.cli import main
    x,j,ini = _input()
    path=tmp_path/'a.xbe';path.write_bytes(x.data)
    patch=tmp_path/'p.jmp';patch.write_text(j)
    cfg=tmp_path/'c.ini';cfg.write_text(ini)
    out=tmp_path/'report.json'
    main(['case-study',str(path),str(patch),'--ini',str(cfg),'--report',str(out)])
    assert 'IN MEMORY ONLY' in capsys.readouterr().out
    assert json.loads(out.read_text())['ini']['linked_embedded_keys']==3


def test_real_halo_case_when_explicit_samples_available():
    import os
    x=os.environ.get('XBETUNE_TEST_HALO2_XBE')
    j=os.environ.get('XBETUNE_TEST_HALO2_JMP')
    i=os.environ.get('XBETUNE_TEST_HALO2_INI')
    if not all((x,j,i)):
        pytest.skip('real proprietary test vectors are intentionally not bundled')
    r=study_paths(x,j,i)
    assert r['source']['sha256']=='21b207e7efdacaf6124a0822837f8be570766a42505057f7fd2d2ba8f409c4fd'
    assert r['jmp']['offset_records']==38
    assert r['reconstruction']['appended_bytes']==0x3000
    assert any(s['after'] and s['after']['name']=='.hacks' for s in r['section_changes'])
    assert r['ini']['linked_embedded_keys']==14
    assert r['detours'][0]['target_va']==0x596000
    assert r['header_flag_changes']['xinit_limit_devkit_memory_cleared']


def test_evidence_graph_has_provenance_not_runtime_proof():
    from xbetune.reference_patch import evidence_dot
    x, j, ini = _input()
    r = study_reference(x, parse_jmp(j), ini)
    graph = r['evidence_graph']
    assert any(n['kind'] == 'external_configuration_path' for n in graph['nodes'])
    assert any(e['relation'] == 'control_transfer' and e['evidence'] == 'instruction_decoded'
               for e in graph['edges'])
    assert any(e['relation'] == 'candidate_external_setting' and e['evidence'] == 'supplied_ini_only'
               for e in graph['edges'])
    assert 'digraph XBETuneReference' in evidence_dot(r)


def test_import_json_twice_and_different_ini_are_separate_events(tmp_path, capsys):
    from xbetune.cli import main
    x, j, ini = _input()
    a = tmp_path / 'reference.json'
    report = study_reference(x, parse_jmp(j), ini)
    a.write_text(json.dumps(report), encoding='utf-8')
    kbfile = str(tmp_path / 'xbetune-kb.json')
    main(['--kb', kbfile, 'reference-import', str(a)])
    main(['--kb', kbfile, 'reference-import', str(a)])
    assert 'already in KB' in capsys.readouterr().out
    kb = KnowledgeBase(kbfile)
    assert kb.stats()['events'] == 1
    assert kb.history(x.sha256())[0]['hash_algorithm'] == 'crc32-initial-ffffffff-final-ffffffff'
    second = study_reference(x, parse_jmp(j), ini.replace('FieldOfView=80', 'FieldOfView=100'))
    assert learn_reference(kb, second)
    assert kb.stats()['events'] == 2
    kb.close()


def test_packaged_halo_research_is_portable_and_never_confirms_runtime(tmp_path):
    from xbetune.reference_patch import validate_study_report
    report_path = Path(__file__).resolve().parents[1] / 'case-studies' / 'Halo2-DLC1.5.study.json'
    r = json.loads(report_path.read_text(encoding='utf-8'))
    validate_study_report(r)
    assert len(r['source_annotations']) >= 12
    assert {a['topic'] for a in r['source_annotations']} >= {'memory_gate','fmv','kernel_cleanup','source_address_mismatch'}
    assert r['ini']['linked_embedded_keys'] == 14
    assert any(n['kind'] == 'external_source_note' for n in r['evidence_graph']['nodes'])
    kb = KnowledgeBase(str(tmp_path / 'portable.json'))
    assert learn_reference(kb, r)
    event = kb.history(r['source']['sha256'])[0]
    assert event['runtime_verified'] is False
    assert event['source_annotations'][0]['confidence'] == 'external_source_only_not_binary_verified'
    assert len(event['changed_sites']) == 39
    assert kb.integrity()['ok']
    kb.close()
