import struct
from pathlib import Path
from types import SimpleNamespace
import pytest
from xbetune import xploder_adapter as X,diag_overlay_patcher as D
from xbetune.xbe import Xbe
from xbetune.patch import PatchError
from tests.test_overlay_sections import image

def fake(args,**kw):
    p=Path(args[1]);raw=p.read_bytes();x=Xbe(raw);length=int(args[3])
    data=bytearray(raw);table=x.sections_addr-x.base;start=(x.size_of_headers+3)&~3
    end=start+56*(x.num_sections+1)+12
    assert end<=min(s.raw_addr for s in x.sections) and not any(raw[x.size_of_headers:end])
    data[start:start+x.num_sections*56]=raw[table:table+x.num_sections*56]
    pos=start+x.num_sections*56;name=pos+56
    va=X.align(max(x.base+x.size_of_image,max(s.vaddr+s.vsize for s in x.sections)))
    data.extend(bytes(length))
    struct.pack_into("<9I20s",data,pos,7,va,length,len(raw),length,x.base+name,0,x.base+name+8,x.base+name+10,bytes(20))
    data[name:name+8]=args[2].encode()+b"\0"
    for o,v in ((0x108,end),(0x10c,va+length-x.base),(0x11c,x.num_sections+1),(0x120,x.base+start)):struct.pack_into("<I",data,o,v)
    p.write_bytes(data);return SimpleNamespace(returncode=0)

def fixture():
    raw=image();struct.pack_into("<I",raw,0x110,0x178)
    struct.pack_into("<II",raw,0x170,0x10480,4);raw[0x480:0x484]=b"LOGO"
    return raw

def test_external_control_exact_restore(tmp_path):
    raw=fixture()
    # Fixture's last raw section ends at EOF; virtual extent is valid.
    p=tmp_path/"input.xbe";p.write_bytes(raw);exe=tmp_path/"helper.exe";exe.write_bytes(b"fixture")
    y,e,j=X.allocate(p,exe,runner=fake)
    assert p.read_bytes()==bytes(raw) and X.restore(y,j)==bytes(raw)
    assert Xbe(y).sections[-1].flags==6 and e["mapped_bytes"]==4096
    y,e,j=X.allocate(p,exe,"data",runner=fake)
    assert Xbe(y).sections[-1].flags==3 and X.restore(y,j)==bytes(raw)

def test_zero_exit_without_append_and_modified_body(tmp_path):
    p=tmp_path/"input.xbe";p.write_bytes(fixture());exe=tmp_path/"helper.exe";exe.write_bytes(b"fixture")
    with pytest.raises(PatchError):X.allocate(p,exe,runner=lambda *a,**k:SimpleNamespace(returncode=0))
    def changed(args,**kw):
        result=fake(args,**kw);q=Path(args[1]);raw=bytearray(q.read_bytes());raw[0x1000]^=1;q.write_bytes(raw);return result
    with pytest.raises(PatchError):X.allocate(p,exe,runner=changed)

def test_shared_workspace(tmp_path):
    raw=fixture();p=tmp_path/"input.xbe";p.write_bytes(raw);exe=tmp_path/"helper.exe";exe.write_bytes(b"fixture")
    out=tmp_path/"workspace.xbe";e=X.export(p,out,exe,runner=fake)
    assert e["mapped_bytes"]==65536 and e["code_bytes"]==e["data_bytes"]==32768
    y=Xbe.load(str(out));assert [(s.name,s.flags,s.raw_size) for s in y.sections[-2:]]==[(".xbtcod",6,32768),(".xbtdat",3,32768)]
    restored=tmp_path/"restored.xbe";D.restore(out,restored)
    assert restored.read_bytes()==p.read_bytes()==bytes(raw)
    with pytest.raises(PatchError):X.workspace(out,exe,runner=fake)
    calls=[]
    def fail_second(args,**kw):
        calls.append(args)
        return fake(args,**kw) if len(calls)==1 else SimpleNamespace(returncode=0)
    bad=tmp_path/"bad.xbe"
    with pytest.raises(PatchError):X.export(p,bad,exe,runner=fail_second)
    assert len(calls)==2 and not bad.exists() and p.read_bytes()==bytes(raw)


def real_fixture():
    """Separate metadata regions; no game data. Upstream reads the full
    certificate struct, library identities, debug paths and logo bitmap."""
    from tests.synth import build
    raw=bytearray(build())
    x=Xbe(raw);base=x.base
    rows=bytes(raw[0x280:0x280+3*56]);libs=bytes(raw[0x400:0x420])
    cert=bytes(raw[0x178:0x178+0xb0])
    raw[0x178:0x1000]=bytes(0x1000-0x178)
    raw[0x184:0x184+len(cert)]=cert
    raw[0x400:0x400+len(rows)]=rows
    raw[0x540:0x560]=libs
    for i,name in enumerate((b".text\0",b".rdata\0",b".data\0")):
        off=0x500+i*8;raw[off:off+len(name)]=name
        struct.pack_into("<III",raw,0x400+i*56+20,base+off,0,base+0x600+i*2)
        struct.pack_into("<I",raw,0x400+i*56+32,base+0x602+i*2)
    full=b"C:\\synthetic\\test.xbe\0";wide="test.xbe\0".encode("utf-16le")
    raw[0x580:0x580+len(full)]=full;raw[0x5c0:0x5c0+len(wide)]=wide
    raw[0x640:0x644]=b"\x01\x02\x03\x04"
    for o,v in ((0x108,0x700),(0x10c,0x5000),(0x110,0x184),(0x118,base+0x184),(0x120,base+0x400),(0x14c,base+0x580),(0x150,base+0x580+len(full)-len(b"test.xbe\0")),(0x154,base+0x5c0),(0x164,base+0x540),(0x168,base+0x540),(0x16c,base+0x550),(0x170,base+0x640),(0x174,4)):
        struct.pack_into("<I",raw,o,v)
    raw[0x650:0x660]=b"FEATURE\0"+bytes(8)
    struct.pack_into("<III",raw,0x178,base+0x650,1,0x11000)
    return bytes(raw)

def test_real_upstream_allocator_when_built(tmp_path):
    import os
    helper=os.environ.get("XBETUNE_TEST_XPLODER")
    if not helper:pytest.skip("Real allocator is built and exercised in Windows CI")
    raw=real_fixture();p=tmp_path/"source.xbe";p.write_bytes(raw)
    out=tmp_path/"expanded.xbe"
    e=X.export(p,out,helper)
    assert e["mapped_bytes"]==65536 and len(out.read_bytes())==len(raw)+65536
    x=Xbe.load(str(out))
    assert X.header_region(x,0x178,16)==b"FEATURE\0"+bytes(8)
    assert X.u32(x.data,0x180)==0x11000
    assert [(s.name,s.flags,s.raw_size) for s in x.sections[-2:]]==[(".xbtcod",6,32768),(".xbtdat",3,32768)]
    restored=tmp_path/"restored.xbe";D.restore(out,restored)
    assert p.read_bytes()==restored.read_bytes()==raw

def test_bundled_location_and_explicit_override(tmp_path,monkeypatch):
    import sys
    folder=tmp_path/"tools"/"XboxImageXploder";folder.mkdir(parents=True)
    exe=folder/"XboxImageXploder.exe";exe.write_bytes(b"fixture")
    monkeypatch.setattr(sys,"frozen",True,raising=False)
    monkeypatch.setattr(sys,"executable",str(tmp_path/"diag-overlay-patcher.exe"))
    monkeypatch.delenv("XBETUNE_XPLODER",raising=False)
    assert X.configured_helper()==exe.resolve()
    override=tmp_path/"override.exe";override.write_bytes(b"fixture")
    assert X.configured_helper(override)==override.resolve()


def test_tight_header_preflight_refuses_without_helper_call(tmp_path):
    raw=bytearray(real_fixture())
    struct.pack_into("<III",raw,0x108,0x1000,0x5000,0x184)
    struct.pack_into("<II",raw,0x170,0x10f00,226)
    x=Xbe(raw)
    with pytest.raises(PatchError,match="30 bytes available"):X.preflight(x)
    p=tmp_path/"tight.xbe";p.write_bytes(raw);helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    with pytest.raises(PatchError,match="header capacity"):X.workspace(p,helper,runner=lambda *a,**k:pytest.fail("must refuse before invoking helper"))

def test_batch_storage_isolated_results(tmp_path,monkeypatch):
    import json
    p=tmp_path/"good.xbe";p.write_bytes(fixture());q=tmp_path/"bad.xbe";q.write_bytes(b"invalid")
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    original=X.export
    monkeypatch.setattr(X,"export",lambda *a,**kw:original(*a,**kw,runner=fake))
    result=D.batch_storage([p,q,p],tmp_path,helper=helper)
    assert result["completed"]==2
    assert [r["status"] for r in result["results"]]==["structurally_verified","blocked"]
    folder=Path(result["folder"])
    assert (folder/"001/default.xbe").is_file()
    assert not (folder/"002/default.xbe").exists()
    assert json.loads((folder/"report.json").read_text())["completed"]==2
    assert p.read_bytes()==bytes(fixture()) and q.read_bytes()==b"invalid"

def test_strict_shared_workspace(tmp_path):
    raw=fixture();p=tmp_path/"source.xbe";p.write_bytes(raw)
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    parts=[("diagnostic-code","code",4097),("overlay-code","code",1024),
           ("ini-scratch","data",4608),("heartbeat","data",64)]
    out,e,j=X.shared_workspace(p,parts,helper,runner=fake)
    assert len(out)-len(raw)==32768
    assert e["code_bytes"]==8192 and e["data_bytes"]==24576
    assert e["section_placement_verified"] and not e["guest_verified"]
    assert p.read_bytes()==X.restore(out,j)==bytes(raw)
    y=Xbe(out)
    for c in e["layout"]["components"]:
        sec=y.section_of_va(c["va"])
        assert sec.flags==(6 if c["role"]=="code" else 3)
        assert c["va"]%16==0 and y.va_to_off(c["va"])==c["raw_offset"]
        assert y.read_va(c["va"],c["bytes"])==bytes(c["bytes"])
    code,overlay=e["layout"]["components"][:2]
    assert overlay["va"]>=code["va"]+code["bytes"]

@pytest.mark.parametrize("parts",[
    [("code","code",16385),("data","data",16384)],
    [("same","code",1),("same","data",1)],
    [("code","code",1),("second","code",1)],
    [("code","code",True),("data","data",1)],
    [("code","code",32768),("data","data",1)],
])
def test_shared_workspace_rejects_invalid_layout(parts):
    with pytest.raises(PatchError):X.shared_plan(parts)

def test_shared_workspace_second_failure_preserves_source(tmp_path):
    raw=fixture();p=tmp_path/"source.xbe";p.write_bytes(raw)
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    calls=[]
    def fail_second(args,**kw):
        calls.append(args)
        return fake(args,**kw) if len(calls)==1 else SimpleNamespace(returncode=0)
    with pytest.raises(PatchError):
        X.shared_workspace(p,[("code","code",4096),("data","data",4096)],helper,runner=fail_second)
    assert len(calls)==2 and p.read_bytes()==bytes(raw)

def test_real_strict_shared_workspace_when_built(tmp_path):
    import os
    helper=os.environ.get("XBETUNE_TEST_XPLODER")
    if not helper:pytest.skip("Real allocator is built and exercised in Windows CI")
    raw=real_fixture();p=tmp_path/"source.xbe";p.write_bytes(raw)
    parts=[("runtime-code","code",4097),("overlay-code","code",2048),
           ("runtime-state","data",7000),("overlay-state","data",4096)]
    out,e,j=X.shared_workspace(p,parts,helper)
    assert e["mapped_bytes"]==32768 and e["section_placement_verified"]
    assert [(s.flags,s.raw_size) for s in Xbe(out).sections[-2:]]==[(6,8192),(3,24576)]
    assert X.restore(out,j)==p.read_bytes()==raw
