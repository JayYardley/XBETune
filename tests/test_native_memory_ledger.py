import struct
from xbetune.native_memory_ledger import sample
from xbetune.memory_ledger import HEADER_BYTES,SAMPLE_BYTES
def test_ledger_reads_headers_not_pointers():
    row={"allocation_call_va":0x10000,"release_call_va":0x10100,"ordinal":165}
    raw=struct.pack("<12I",0,0,3,2,0,1,1,1,4096,8192,100,0)
    requests=[]
    def read(va,n):
        requests.append((va,n));return raw
    v=sample(read,0x20000,[row])
    assert requests==[(0x20000,HEADER_BYTES)]*2
    assert v["allocation_lifetime_ledgers"][0]["observed_peak_requested_bytes"]==8192
    assert v["allocation_lifetime_ledgers"][0]["matched_releases"]==1
def test_changing_header_not_used():
    calls=[]
    def read(va,n):
        calls.append(va);return bytes(n) if len(calls)==1 else bytes([1])+bytes(n-1)
    assert sample(read,0,[{}])["observed_site_count"]==0
