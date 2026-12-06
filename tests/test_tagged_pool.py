import struct
from types import SimpleNamespace as NS
import pytest
from xbetune import tagged_pool as T,memory_preparation as M
from xbetune.xbdm_reader import DebugError

def test_pool_snapshot_reports_internal_not_physical_slack():
    head=0x20000;node=0x30000
    raw=bytearray(116)
    for off,value in ((0,T.POOL),(4,0),(8,0x800000),(72,0x100000),(76,0x200000),(84,0x600000),(96,0x180000),(100,0x300000),(112,T.PEND)):
        struct.pack_into("<I",raw,off,value)
    read=lambda va,n:struct.pack("<I",node) if va==head else bytes(raw)
    result=T.snapshot(read,{"head_va":head})
    assert result["pools"][0]["peak_accounted_bytes"]==0x300000
    assert result["pools"][0]["internal_free_bytes"]==0x600000
    assert not result["physical_recovery_verified"]
    struct.pack_into("<I",raw,4,node)
    with pytest.raises(DebugError):T.snapshot(read,{"head_va":head})

def test_failed_hd_reopens_memory_only_on_revision_upgrade():
    s={"history":[{"key":"baseline","outcome":"works"},{"key":"plan:failed","outcome":"freeze"}],
       "hardware":{"ram_mb":64},"memory_preparation":{"memory_scan_revision":185}}
    assert M.revisit(s)
    s["memory_preparation"]["memory_scan_revision"]=M.MEMORY_SCAN_REVISION
    assert not M.revisit(s)
    s["history"][-1]["outcome"]="works"
    s["memory_preparation"]["memory_scan_revision"]=185
    assert not M.revisit(s)

def test_pool_discovery_requires_constructor_and_accounting():
    def ins(base,rows):return [(base+i*4,4,m,o) for i,(m,o) in enumerate(rows)]
    constructor=[("mov","dword ptr [esi], 0x4c4f4f50"),("mov","dword ptr [esi + 0x70], 0x444e4550"),
                 ("mov","eax, dword ptr [0x20000]"),("mov","dword ptr [esi + 4], eax"),
                 ("mov","dword ptr [0x20000], esi")]
    accounting=[("mov","eax, dword ptr [esi + 0x48]"),("cmp","eax, dword ptr [esi + 0x60]"),
                ("jbe","0x12010"),("mov","dword ptr [esi + 0x60], eax"),
                ("mov","eax, dword ptr [esi + 0x4c]"),("cmp","eax, dword ptr [esi + 0x64]"),
                ("jbe","0x12020"),("mov","dword ptr [esi + 0x64], eax")]
    funcs={v:NS(va=v,size=32) for v in (0x10000,0x11000,0x12000)}
    code={0x10000:ins(0x10000,constructor),0x11000:ins(0x11000,constructor),0x12000:ins(0x12000,accounting)}
    raw=struct.pack("<2I",T.POOL,T.PEND)+b"\x4c\x64\x48\x60\x54\x76"+bytes(18)
    x=NS(read_va=lambda *a:raw,section_of_va=lambda va:NS(writable=True,flags=2,vaddr=va,vsize=4))
    res=NS(funcs=funcs,disasm_function=lambda va:code[va])
    assert T.discover(x,res)[0]["head_va"]==0x20000
    code[0x12000]=[]
    assert not T.discover(x,res)
