"""Export a verified, original-relative binary JMP, including APPEND.

Does not sign an XBE, claim hardware qualification, or package INI/assets.
The parser is the same one used for importing community JMPs; independently
replay every emitted record before publishing. Search records must match
uniquely on the exact source and on the sequential replay image.
"""
import hashlib,struct,zlib
from pathlib import Path
from .reference_patch import parse_jmp
from .runtime_graphics import section_digest
from .patch import PatchError

MAX_IMAGE=64*1024*1024
MAX_RECORDS=8192
MAX_PADDING=128
MAX_RUN=65536

def verify_sections(x):
    ranges=[]
    if not 1<=len(x.sections)<=1024:raise PatchError("Invalid XBE section count")
    for s in x.sections:
        a,b=s.raw_addr,s.raw_addr+s.raw_size
        d=s.header_off+36
        if not 0<=d<=x.size_of_headers-20 or d+20>len(x.data):raise PatchError("Section digest outside headers")
        if not s.raw_size:continue
        if not x.size_of_headers<=a<b<=len(x.data):raise PatchError("Section raw extent outside image")
        ranges.append((a,b))
        if section_digest(bytes(x.data[a:b]))!=bytes(x.data[d:d+20]):raise PatchError("Active section checksum differs: "+s.name)
    ranges.sort()
    if any(b>c for (_,b),(c,_) in zip(ranges,ranges[1:])):raise PatchError("Overlapping raw XBE sections")
    return len(ranges)

def spans(a,b,merge_gap=0):
    start=None;last=None
    for i,(x,y) in enumerate(zip(a,b)):
        if x==y:continue
        if start is None:start=last=i
        elif i-last>merge_gap+1 or i-start>=MAX_RUN:
            yield start,last+1;start=last=i
        else:last=i
    if start is not None:yield start,last+1

def clean(text):
    # Prevent an untrusted metadata/comment string becoming a JMP directive
    # or a disabled record marker.
    return " ".join(str(text).split()).replace("[-]","").replace("\x00","")[:180]

def label(original,patched,a,b,recipes):
    labels=[]
    for r in recipes:
        off=original.va_to_off(r.va)
        if off is not None and off<b and a<off+len(r.new) and r.description:
            labels.append(clean(r.description))
    if labels:return "; ".join(dict.fromkeys(labels))[:240]
    for s in patched.sections:
        d=s.header_off+36
        if d<=a and b<=d+20:return "Refresh "+clean(s.name)+" section SHA-1"
    if a<patched.size_of_headers:return "XBE header / section metadata update"
    for s in patched.sections:
        if s.raw_addr<=a<b<=s.raw_addr+s.raw_size:return "Modified "+clean(s.name)+" bytes at file offset 0x%X"%a
    return "Binary change at file offset 0x%X"%a

def replay(original,text):
    data=bytearray(original);used=[];appended=False
    for r in parse_jmp(text).actions:
        if r.kind=="append":
            if appended:raise PatchError("Multiple append records")
            data.extend(r.data);appended=True;continue
        if appended:raise PatchError("APPEND must be final")
        if r.kind=="offset":a=r.offset
        elif r.kind=="search":
            a=data.find(r.old)
            if a<0 or data.find(r.old,a+1)>=0:raise PatchError("Ambiguous or missing search record")
        else:raise PatchError("Unsupported export record")
        b=a+len(r.data)
        if not 0<=a<b<=len(original) or any(a<v and u<b for u,v in used):raise PatchError("Export record overlaps or exceeds original image")
        used.append((a,b));data[a:b]=r.data
    return bytes(data)

def build(original,patched,*,mode="offset",padding=10,recipes=(),author="XBETune"):
    if mode not in ("offset","search"):raise PatchError("Choose offset or search export")
    if type(padding)!=int or not 0<=padding<=MAX_PADDING:raise PatchError("Invalid search padding")
    a,b=bytes(original.data),bytes(patched.data)
    if len(b)<len(a):raise PatchError("JMP truncation is unsupported")
    if len(b)>MAX_IMAGE or not a or a==b:raise PatchError("Unsupported size or identical input")
    count=verify_sections(patched)
    if original.cert is None or patched.cert is None or original.cert.title_id!=patched.cert.title_id:raise PatchError("XBE title identity differs")
    c=original.cert;region=", ".join(name for bit,name in ((1,"NTSC"),(2,"JAPAN"),(4,"PAL"),(0x80000000,"Debug")) if c.region&bit)
    lines=["#Jay's Magic Patcher (www.jayxbox.com)","system=Xbox","game-title="+clean(c.title_name),
        "region="+region,"version=%08X {%08X}"%(c.title_id,zlib.crc32(a)&0xffffffff),
        "author="+clean(author),"notes=Binary-only export; hardware compatibility and external configuration are not established by this file."]
    # Merge short unchanged gaps to keep search context disjoint and avoid
    # thousands of byte-only records in changed header/digest blocks.
    records=list(spans(a,b,2*padding if mode=="search" else 8))
    if len(records)>MAX_RECORDS:raise PatchError("Too many JMP records")
    work=bytearray(a)
    for i,(start,end) in enumerate(records):
        if mode=="offset":
            lines.extend(["#"+label(original,patched,start,end,recipes),"0x%X:%s"%(start,b[start:end].hex().upper())])
        else:
            left=records[i-1][1] if i else 0
            right=records[i+1][0] if i+1<len(records) else len(a)
            # Reserve independent context on each side of a gap. Sequential
            # verification also catches a replacement creating a later match.
            left=(left+start+1)//2 if i else 0
            right=(right+end)//2 if i+1<len(records) else len(a)
            found=None
            for p in sorted(set((padding,32,64,MAX_PADDING))):
                lo,hi=max(left,start-p),min(right,end+p)
                old=a[lo:hi]
                if a.find(old)==lo and a.find(old,lo+1)<0 and work.find(old)==lo and work.find(old,lo+1)<0:
                    found=(lo,hi,old);break
            if found is None:raise PatchError("Search pattern not uniquely identifiable at 0x%X; use exact offsets"%start)
            lo,hi,old=found
            lines.extend(["#"+label(original,patched,start,end,recipes),old.hex().upper(),b[lo:hi].hex().upper()])
            work[lo:hi]=b[lo:hi]
    if len(b)>len(a):
        lines.extend(["#Append %d bytes of additional XBE data (including padding)"%(len(b)-len(a)),"APPEND:"+b[len(a):].hex().upper()])
    text="\n".join(lines)+"\n"
    if replay(a,text)!=b:raise PatchError("JMP replay differs from intended output")
    return text,{"schema":"xbetune-jmp-export-v1","source_sha256":hashlib.sha256(a).hexdigest(),
        "patched_sha256":hashlib.sha256(b).hexdigest(),"mode":mode,"record_count":len(records)+(len(b)>len(a)),
        "appended_bytes":len(b)-len(a),"verified_file_backed_sections":count,"byte_identical":True,
        "runtime_verified":False,"binary_only":True}

def export(original,patched,path,**kwargs):
    text,info=build(original,patched,**kwargs)
    p=Path(path)
    if p.suffix.lower()!=".jmp":raise PatchError("Choose a .JMP output")
    with p.open("x",encoding="utf-8",newline="\n") as stream:stream.write(text)
    return info
