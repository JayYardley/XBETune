import struct
import pytest
from xbetune import arena_capacity as A
from xbetune.analysis import Analyzer
from xbetune.xbe import Xbe
from tests.test_allocation_lifetime import fixture
from tests.synth import TEXT,DATA,RDATA

def image(extent=4096,guard=True,shared=False):
    x,_,_,_=fixture(165,171)
    data=bytearray(x.data)
    p=lambda v:struct.pack("<I",v)
    base,cursor,end=DATA+0xc00,DATA+0xc04,DATA+0xc08
    init=b"\x68"+p(4096)+b"\xff\x15"+p(RDATA+8)+b"\xa3"+p(base)+b"\xa3"+p(cursor)+b"\x8d\x88"+p(extent)+b"\x89\x0d"+p(end)
    code=b"\x55\x8b\xec"+init+(init if shared else b"")+b"\x5d\xc3"
    data[0x1000:0x1100]=code+b"\xcc"*(0x100-len(code))
    # Two forward branches target the same failure return.
    bump=b"\xa1"+p(cursor)+b"\x05"+p(256)+(b"\x72" if guard else b"\x74")+b"\x0f"+b"\x3b\x05"+p(end)+b"\x77\x07"+b"\xa3"+p(cursor)+b"\xc3\x90\x31\xc0\xc3"
    data[0x1100:0x1200]=bump+b"\xcc"*(0x100-len(bump))
    x=Xbe(bytes(data));return x,Analyzer(x,symbols=False).run()

def test_capacity_and_usage():
    x,r=image()
    a=next(a for a in A.scan(x,r)[0] if a.base==DATA+0xc00)
    assert a.capacity==4096 and len(a.checked_bumps)==1 and not a.ambiguous
    assert A.usage(a,0x100000,0x100100,0x101000)=={"capacity_bytes":4096,"observed_cursor_bytes":256,"remaining_cursor_bytes":3840}
    with pytest.raises(ValueError):A.usage(a,0x100000,0x102000,0x101000)
    with pytest.raises(ValueError):A.usage(a,0x100000,0x100100,0x101001)
    assert A.summary(x,r)["counts"]["checked_bump_arenas"]==1

def test_mismatched_extent_and_unchecked_bump():
    x,r=image(extent=8192)
    assert not A.scan(x,r)[0]
    x,r=image(guard=False)
    a=A.scan(x,r)[0][0]
    assert not a.checked_bumps
    with pytest.raises(ValueError):A.usage(a,0x100000,0x100100,0x101000)

def test_shared_slots_and_branch_refusal():
    x,r=image(shared=True)
    assert all(a.ambiguous for a in A.scan(x,r)[0])
    x,r=image()
    a=A.scan(x,r)[0][0]
    r.branch_destinations.add(a.call+6)
    assert not A.scan(x,r)[0]
