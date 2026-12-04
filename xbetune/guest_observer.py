"""Read-only guest image path sampling through QMP HMP virtual memory.

The Xbox kernel's PE32 export directory identifies ordinal 326. The
observer does not use a version-specific exported variable address,
write memory, resume execution, or infer execution from a filename alone.
The traditional kernel and XBE load addresses are guarded by signatures.
A failed read (including during reboot) is explicitly inconclusive.
"""
import hashlib,re,struct
KBASE=0x80010000
MAX_KERNEL=0x01000000

def parse_hmp_bytes(text,address,size):
    data=bytearray()
    for line in text.splitlines():
        match=re.fullmatch(r'\s*(?:0x)?([0-9a-fA-F]{8,16}):\s*((?:0x[0-9a-fA-F]{2}\s*)+)\s*',line)
        if not match:raise ValueError("Unexpected QMP memory response")
        if int(match[1],16)!=address+len(data):raise ValueError("QMP memory addresses differ")
        data.extend(int(x,16) for x in match[2].split())
    if len(data)!=size:raise ValueError("Incomplete QMP memory response")
    return bytes(data)

def observe(read):
    def read_exact(va,n):
        if not 0x10000<=va<=0xffffffff or not 1<=n<=512 or va+n>0x100000000:raise ValueError("Unsafe read span")
        raw=read(va,n)
        if len(raw)!=n:raise ValueError("Incomplete memory")
        return raw
    def u32(data,offset=0):return struct.unpack_from("<I",data,offset)[0]
    def krva(rva,n):
        if rva<0 or rva+n>size:raise ValueError("Kernel RVA outside image")
        return read_exact(KBASE+rva,n)
    if read_exact(0x10000,4)!=b"XBEH":raise ValueError("No loaded XBE header")
    hdr=read_exact(KBASE,64)
    if hdr[:2]!=b"MZ":raise ValueError("Kernel DOS signature absent")
    peoff=u32(hdr,60)
    if not 64<=peoff<=4096:raise ValueError("PE offset outside bounds")
    pe=read_exact(KBASE+peoff,128)
    if pe[:6]!=b"PE\0\0\x4c\x01" or pe[24:26]!=b"\x0b\x01":raise ValueError("Kernel PE32 signature absent")
    size=u32(pe,24+56)
    if not 0x1000<=size<=MAX_KERNEL:raise ValueError("Kernel image size outside bounds")
    rva,export_size=struct.unpack_from("<II",pe,24+96)
    if not 40<=export_size<=size or rva+export_size>size:raise ValueError("Invalid kernel export directory")
    exp=krva(rva,40)
    ordinal_base,nfunc=struct.unpack_from("<II",exp,16)
    idx=326-ordinal_base
    if not 0<=idx<nfunc<=4096:raise ValueError("Kernel image filename export missing")
    target=u32(krva(u32(exp,28)+idx*4,4))
    if not target or rva<=target<rva+export_size:raise ValueError("Null or forwarded export unsupported")
    s=krva(target,8)
    length,capacity,ptr=struct.unpack("<HHI",s)
    if not 1<=length<=capacity<=512 or not 0x10000<=ptr<0xfffffe00:raise ValueError("Invalid counted path")
    raw=read_exact(ptr,length)
    path=raw.decode("ascii")
    if any(ord(c)<32 or ord(c)>126 for c in path) or not path.lower().endswith(".xbe") or not re.match(r"(?i)^\\Device\\(?:CdRom0|Harddisk0\\Partition[0-9]+)[\\;]",path):
        raise ValueError("Unexpected loaded path")
    # Re-check the XBE and export value after reading the string to reduce
    # mixed observations if a reboot occurs between monitor requests.
    if read_exact(0x10000,4)!=b"XBEH" or krva(target,8)!=s:raise ValueError("Guest image changed during sample")
    return path

def summarize_path(path):
    # Disc paths are game-relative; HDD directory names can be private.
    match=re.match(r"(?i)^\\Device\\CdRom0[\\;](.+)$",path)
    if match:
        parts=match[1].replace(";","\\").split("\\")
        if any(not v or v in (".","..") or any(c in '<>:"|?*/' for c in v) for v in parts):
            raise ValueError("Unsafe disc path")
        return {"device":"disc","path":"/".join(parts)}
    return {"device":"other","path_sha256":hashlib.sha256(path.casefold().encode("ascii")).hexdigest()}
