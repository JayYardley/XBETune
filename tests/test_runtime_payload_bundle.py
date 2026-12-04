import json,struct,shutil,sys
import pytest
from xbetune import runtime_payload_bundle as B,runtime_inject as J
from xbetune.patch import PatchError

def record():
    data=b"\xb8"+struct.pack("<I",B.BASE+5)+b"\xc3"
    return {"code_hex":data.hex(),"code_sha256":B.digest(data),"entry_offset":0,"absolute_offsets":[1]}

def test_relocates_only_explicit_internal_words():
    r=record();data,entry=B.relocate(r,0x15000)
    assert data==b"\xb8"+struct.pack("<I",0x15005)+b"\xc3" and entry==0x15000
    for bad in ({**r,"absolute_offsets":[1,1]},{**r,"absolute_offsets":[5]},
                {**r,"absolute_offsets":[True]},{**r,"code_sha256":"0"*64}):
        with pytest.raises(ValueError):B.relocate(bad,0x15000)
    with pytest.raises(ValueError):B.relocate(r,0x15001)

def test_bundle_loader_without_compiler(tmp_path,monkeypatch):
    source=tmp_path/"reader.c";source.write_bytes(b"fixture")
    path=tmp_path/"runtime_payloads.json"
    manifest={"schema":B.SCHEMA,"source_sha256":B.digest(source.read_bytes()),
              "base":B.BASE,"alignment":B.ALIGNMENT,"entries":dict.fromkeys(B.ENTRIES,record())}
    path.write_text(json.dumps(manifest),encoding="ascii")
    monkeypatch.setattr(B,"BUNDLE",path)
    monkeypatch.setattr(B,"SOURCE",source)
    monkeypatch.setattr(sys,"frozen",True,raising=False)
    monkeypatch.setattr(shutil,"which",lambda *a:pytest.fail("No local compiler lookup permitted"))
    assert J.compile_payload(0x16000)==B.relocate(record(),0x16000)
    with pytest.raises(PatchError,match="aligned"):J.compile_payload(0x16001)
    source.write_bytes(b"changed")
    with pytest.raises(PatchError,match="identity differs"):J.compile_payload(0x16000)

def test_real_bundled_entries_if_available():
    if not B.BUNDLE.is_file():pytest.skip("CI-generated build artifact")
    for name in B.ENTRIES:
        expected=B.load(B.BUNDLE,name,0x20100,source=B.SOURCE)
        assert J.compile_payload(0x20100,entry_name=name)==expected
        if sys.platform.startswith("linux") and shutil.which("gcc"):
            assert J.compile_payload(0x20100,source=B.SOURCE,entry_name=name)==expected

@pytest.mark.skipif(not sys.platform.startswith("linux") or not shutil.which("gcc"),reason="Linux linker required")
def test_relocation_table_and_native_link_match(tmp_path):
    source=tmp_path/"fixture.c"
    source.write_text('static const char message[]="runtime";\n'
                      'const char *xbt_load_enabled(void) {return message;}\n',encoding="ascii")
    raw,va,offsets=B.link(source,"xbt_load_enabled",B.BASE,relocations=True)
    assert offsets
    r={"code_hex":raw.hex(),"code_sha256":B.digest(raw),"entry_offset":va-B.BASE,"absolute_offsets":offsets}
    expected,entry,_=B.link(source,"xbt_load_enabled",0x15000)
    assert B.relocate(r,0x15000)==(expected,entry)

def test_cross_platform_source_identity():
    assert B.source_digest(b"int x;\r\n")==B.source_digest(b"int x;\n")
    assert B.source_digest(b"int y;\r\n")!=B.source_digest(b"int x;\n")
    assert B.digest(b"int x;\r\n")!=B.digest(b"int x;\n")
