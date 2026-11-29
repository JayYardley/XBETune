"""Community JMP index fixtures; all payloads are synthetic and noncommercial."""
from pathlib import Path
import json
import zipfile
import zlib

import pytest

from xbetune.patch_catalog import build_catalog, match_xbe, parse_definition, SCHEMA
from xbetune.reference_patch import parse_jmp
from tests.synth import build
from xbetune.xbe import Xbe


PATCH = """#Jay's Magic Patcher
system=Xbox
game-title=Fixture
region=NTSC
version=4D530064 (MS-100) {A1B2C3D4}
author=Unknown
notes=720p patched <br> MAY distort image
#[-] Bad replacement (disabled by author)
01020304
05060708
#Active 720p Window Views
0x2A00:0005D0020100
#Active Aspect
0x2A20:398EE33F
#[-] Ignore this offset too
0x100:AA
#Active injected code
APPEND:6800200300C3
"""


def test_definitions_keep_disabled_records_out_of_evidence():
    result = parse_definition("Someone/Fixture {720p} (NTSC) [Unknown].JMP", PATCH.encode())
    assert result["title_id"] == "4D530064"
    assert result["crc32_expected"] == "A1B2C3D4"
    assert result["active_records"] == 3
    assert result["disabled_records"] == 2
    assert result["record_counts"]["disabled_search_replace"] == 1
    assert result["record_counts"]["disabled_offset"] == 1
    assert result["record_counts"]["append"] == 1
    assert "1280_and_720_values" in result["structural_clues"]
    assert result["verification"] == "untested_by_xbetune"
    assert "NOT VERIFIED" not in result["notes"]
    assert "<br>" not in result["notes"]
    assert result["assessment"] != "verified_native_720p"
    assert result["source_url"].startswith("https://github.com/")


def test_strict_patch_parser_never_includes_disabled_records():
    parsed = parse_jmp(PATCH)
    assert parsed.disabled == 2
    assert [r.kind for r in parsed.actions] == ["offset", "offset", "append"]
    assert parsed.actions[0].offset == 0x2A00
    assert parsed.actions[1].offset == 0x2A20


def test_upscale_and_display_only_are_not_marked_true_hd():
    suspicious = parse_definition(
        "Developer/Game {720p - Upscale} (GLOBAL) [Developer].JMP",
        "game-title=Game\nnotes=upscaled 1280x720, some tiled back buffer problems\n#viewport\n0x3000:0005D002\n",
    )
    assert suspicious["assessment"] == "upscale_claim_or_warning"
    assert any("upscale" in s.lower() for s in suspicious["warnings"])
    display = parse_definition(
        "Author/Game {720p} (NTSC) [Author].JMP",
        "#Window Views\n0x2800:0005D002\n")
    assert display["assessment"] == "display_table_only_candidate"
    assert display["verification"] == "untested_by_xbetune"


def test_zip_catalog_without_extraction_and_exact_crc_match(tmp_path):
    zf = tmp_path / "magic.zip"
    with zipfile.ZipFile(zf, "w") as z:
        z.writestr("Magic-main/Author/Fixture {720p} (NTSC) [Unknown].JMP", PATCH)
        z.writestr("Magic-main/Author/Fixture {720p} (NTSC) [Unknown].JMP", PATCH)  # duplicate
        z.writestr("Magic-main/README.md", "ignored")
    result = build_catalog(zf)
    assert result["schema"] == SCHEMA
    assert result["count"] == 1
    assert result["import_errors"]
    same = match_xbe(result["definitions"], 0x4D530064, 0xA1B2C3D4)
    assert len(same) == 1
    assert same[0]["identity_match"] == "title_id_and_crc32"
    assert same[0]["safe_to_auto_apply"] is False
    changed = match_xbe(result["definitions"], 0x4D530064, 0xA1B2C3D5)
    assert changed[0]["identity_match"] == "title_id_only_unverified"
    assert match_xbe(result["definitions"], 0x4D530065, 0xA1B2C3D4) == []


def test_local_dir_build_and_cli_output(tmp_path, capsys):
    from xbetune.cli import main
    folder = tmp_path / "input" / "Author"
    folder.mkdir(parents=True)
    (folder / "Fixture {720p} (NTSC) [Unknown].JMP").write_text(PATCH)
    catalog = tmp_path / "catalog.json"
    main(["catalog", "--source", str(tmp_path / "input"), "--out", str(catalog)])
    out = json.loads(catalog.read_text())
    assert out["count"] == 1
    assert "1" in capsys.readouterr().out
    fixture = tmp_path / "fixture.xbe"
    fixture.write_bytes(build())
    main(["catalog", "--catalog", str(catalog), "--match", str(fixture)])
    assert "No patch definitions" in capsys.readouterr().out


def test_bad_catalog_zip_limit(tmp_path):
    z = tmp_path / "large.zip"
    with zipfile.ZipFile(z, "w") as out:
        out.writestr("Patch-main/a.jmp", b"0x120:AB\n" * 230000)
    result = build_catalog(z)
    assert result["count"] == 0


def test_catalog_never_executes_jmp_text():
    malicious = parse_definition(
        "Whatever {720p} (NTSC) [Author].JMP",
        "#Test\n0x200:AA\nimport os; os.system('evil')\n")
    assert malicious["active_records"] == 1
    assert len(malicious["parse_issues"]) == 1


def test_halo2_dlc_real_reference_optional():
    """Known Grimdoomer test case: local commercial XBE/JMP kept outside Git."""
    import os
    src = os.getenv("XBETUNE_TEST_HALO2_XBE")
    jmp = os.getenv("XBETUNE_TEST_HALO2_JMP")
    if not src or not jmp:
        pytest.skip("user-supplied Halo 2 XBE/JMP are not bundled")
    xbe = Xbe.load(src)
    d = parse_definition("grimdoomer/Halo 2 - DLC {720p} (GLOBAL) [grimdoomer 1.1].JMP", Path(jmp).read_bytes())
    assert d["active_records"] == 39
    assert d["record_counts"]["offset"] == 38
    assert d["record_counts"]["append"] == 1
    assert d["disabled_records"] >= 1
    assert d["crc32_expected"] == f"{zlib.crc32(bytes(xbe.data)) & 0xffffffff:08X}"
    assert match_xbe([d], xbe.identity()["title_id"], zlib.crc32(bytes(xbe.data)))[0]["identity_match"] == "title_id_and_crc32"
    assert d["verification"] != "verified_native_720p"
