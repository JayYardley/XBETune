import struct
from pathlib import Path
from types import SimpleNamespace
import pytest
from xbetune import xploder_adapter as X,overlay_sections as S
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
    raw=image();struct.pack_into("<I",raw,0x110,0x178);return raw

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
