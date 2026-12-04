"""Bounded IPS reconstruction for private same-layout reference studies.

IPS has no source checksum. The supplied XBE is a declared research baseline,
not an authenticated match. No original or reconstructed binary is written.
"""
from hashlib import sha256
from pathlib import Path
from .xbe import Xbe
from .reference_pair import study_pair,MAX_FILE
from .reference_patch import ReferencePatchError

MAX_PATCH=16*1024*1024
MAX_RECORDS=16384

def reconstruct(source,patch):
    if not isinstance(source,(bytes,bytearray)) or not 0<len(source)<=MAX_FILE:
        raise ReferencePatchError("Invalid source size")
    if not isinstance(patch,bytes) or not 8<=len(patch)<=MAX_PATCH or not patch.startswith(b"PATCH"):
        raise ReferencePatchError("Invalid IPS header or size")
    i=5;records=[];written=0
    while True:
        if i+3>len(patch):raise ReferencePatchError("Missing IPS EOF")
        if patch[i:i+3]==b"EOF":
            i+=3
            break
        if i+5>len(patch) or len(records)>=MAX_RECORDS:raise ReferencePatchError("Truncated or excessive IPS records")
        off=int.from_bytes(patch[i:i+3],"big")
        n=int.from_bytes(patch[i+3:i+5],"big");i+=5
        rle=n==0
        if rle:
            if i+3>len(patch):raise ReferencePatchError("Truncated IPS RLE")
            n=int.from_bytes(patch[i:i+2],"big")
            if not n:raise ReferencePatchError("Zero-length IPS RLE")
            data=patch[i+2:i+3]*n;i+=3
        else:
            if i+n>len(patch):raise ReferencePatchError("Truncated IPS payload")
            data=patch[i:i+n];i+=n
        if off+n>len(source):raise ReferencePatchError("IPS changes source length; same-layout research only")
        written+=n
        if written>MAX_FILE:raise ReferencePatchError("IPS write budget exceeded")
        records.append((off,data,rle))
    tail=patch[i:]
    if tail and (len(tail)!=3 or int.from_bytes(tail,"big")!=len(source)):
        raise ReferencePatchError("Unsupported IPS trailer or resize request")
    # Standard IPS may allow ordered overlaps; refuse ambiguous reference
    # recipes instead of silently treating them as independent evidence.
    ordered=sorted(records,key=lambda r:r[0])
    if any(a[0]+len(a[1])>b[0] for a,b in zip(ordered,ordered[1:])):
        raise ReferencePatchError("Overlapping IPS records require separate review")
    out=bytearray(source)
    for off,data,_ in records:out[off:off+len(data)]=data
    return bytes(out),{"format":"IPS","patch_sha256":sha256(patch).hexdigest(),
        "record_count":len(records),"rle_records":sum(r[2] for r in records),
        "record_bytes":written,"actual_changed_bytes":sum(a!=b for a,b in zip(source,out)),
        "source_checksum_embedded":False,"source_match_authenticated":False,
        "explicit_size_trailer":bool(tail)}

def study_ips(original,patch,*,mode_table=None):
    data,meta=reconstruct(original.data,patch)
    result=study_pair(original,Xbe(data),mode_table=mode_table)
    result["reference_patch"]=meta
    return result

def read_patch(path):
    with Path(path).open("rb") as stream:data=stream.read(MAX_PATCH+1)
    if len(data)>MAX_PATCH:raise ReferencePatchError("IPS exceeds size limit")
    return data
