import struct
from pathlib import Path
from types import SimpleNamespace
import pytest
from xbetune import xploder_adapter as X,overlay_sections as S
from xbetune.xbe import Xbe
from xbetune.patch import PatchError
from tests.test_overlay_sections import image

def fake(args,**kw):
    # Independent synthetic output fixture; not the third-party executable.
    p=Path(args[1]);raw=p.read_bytes();y,e,j=S.plan(raw)
    z=Xbe(y);s=z.sections[-2]
    # Keep first appended section only, retain original header metadata.
    data=bytearray(y[:-4096]);struct.pack_into("<I",data,0x11c,z.num_sections-1)
    struct.pack_into("<I",data,s.header_off,7)
    struct.pack_into("<I",data,0x10c,s.vaddr+s.vsize-z.base)
    no=struct.unpack_from("<I",data,s.header_off+20)[0]-z.base
    data[no:no+8]=args[2].encode()+b"\0"
    p.write_bytes(data)
    return SimpleNamespace(returncode=0)

def test_external_control_exact_restore(tmp_path):
    raw=image()
    # Fixture's last raw section ends at EOF; virtual extent is valid.
    p=tmp_path/"input.xbe";p.write_bytes(raw);exe=tmp_path/"helper.exe";exe.write_bytes(b"fixture")
    y,e,j=X.allocate(p,exe,runner=fake)
    assert p.read_bytes()==bytes(raw) and X.restore(y,j)==bytes(raw)
    assert Xbe(y).sections[-1].flags==6 and e["mapped_bytes"]==4096
    y,e,j=X.allocate(p,exe,"data",runner=fake)
    assert Xbe(y).sections[-1].flags==3 and X.restore(y,j)==bytes(raw)

def test_zero_exit_without_append_and_modified_body(tmp_path):
    p=tmp_path/"input.xbe";p.write_bytes(image());exe=tmp_path/"helper.exe";exe.write_bytes(b"fixture")
    with pytest.raises(PatchError):X.allocate(p,exe,runner=lambda *a,**k:SimpleNamespace(returncode=0))
    def changed(args,**kw):
        result=fake(args,**kw);q=Path(args[1]);raw=bytearray(q.read_bytes());raw[0x1000]^=1;q.write_bytes(raw);return result
    with pytest.raises(PatchError):X.allocate(p,exe,runner=changed)
