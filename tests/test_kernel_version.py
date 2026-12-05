import struct
from xbetune.kernel_version import resolve,module_range
import pytest

def test_live_export_resolution_and_rejection():
    buf=bytearray(8192);buf[:2]=b"MZ";struct.pack_into("<I",buf,60,128)
    buf[128:132]=b"PE\0\0";struct.pack_into("<H",buf,132,0x14c);struct.pack_into("<H",buf,148,224)
    opt=152;struct.pack_into("<H",buf,opt,0x10b);struct.pack_into("<III",buf,opt+92,1,512,128)
    struct.pack_into("<4I",buf,528,1,400,0,1024)
    struct.pack_into("<I",buf,1024+323*4,4096);struct.pack_into("<4H",buf,4096,1,0,5838,1)
    assert resolve(lambda a,n:bytes(buf[a:a+n]),len(buf))["build"]==5838
    struct.pack_into("<I",buf,1024+323*4,520)
    with pytest.raises(ValueError,match="forwarded"):resolve(lambda a,n:bytes(buf[a:a+n]),len(buf))
    assert module_range(['name="xboxkrnl.exe" base=0x80010000 size=0x100000'])==(0x80010000,0x100000)
