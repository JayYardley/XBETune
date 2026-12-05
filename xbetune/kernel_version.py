"""Resolve the loaded Xbox kernel version export using bounded PE reads.
The callback reads only the selected module's readable mapped memory.
No fixed kernel export address or XBDM version inference.
"""
import struct,re

def module_range(lines):
    candidates=[]
    for line in lines:
        m=re.search(r'(?i)(?:^|\s)name="([^"]+)"',line)
        if not m or m[1].replace("\\","/").rsplit("/",1)[-1].lower()!="xboxkrnl.exe":continue
        fields={k.lower():int(v,16) for k,v in re.findall(r"\b(base|size)=0x([a-f0-9]+)",line,re.I)}
        a,n=fields.get("base",0),fields.get("size",0)
        if 0x80000000<=a<0x90000000 and 4096<=n<=16*1024*1024 and a+n<=0x90000000:candidates.append((a,n))
    if len(candidates)!=1:raise ValueError("No unique reported Xbox kernel module")
    return candidates[0]

def resolve(read,size):
    def get(rva,n):
        if not 0<=rva<=size-n or not 1<=n<=64:raise ValueError("Kernel PE read outside module")
        b=read(rva,n)
        if len(b)!=n:raise ValueError("Short kernel PE read")
        return b
    d=get(0,64)
    if d[:2]!=b"MZ":raise ValueError("Kernel DOS header missing")
    off=struct.unpack_from("<I",d,60)[0]
    if not 64<=off<=4096:raise ValueError("Invalid kernel PE offset")
    pe=get(off,24)
    if pe[:4]!=b"PE\0\0" or struct.unpack_from("<H",pe,4)[0]!=0x14c or struct.unpack_from("<H",pe,20)[0]<104:raise ValueError("Unsupported kernel PE header")
    opt=off+24
    if get(opt,2)!=b"\x0b\x01" or struct.unpack("<I",get(opt+92,4))[0]<1:raise ValueError("Kernel PE32 export directory absent")
    export,n=struct.unpack("<II",get(opt+96,8))
    if not 40<=n<=size or export+n>size:raise ValueError("Invalid kernel export extent")
    e=get(export,40)
    base,count,_,table=struct.unpack_from("<4I",e,16)
    index=324-base
    if not 0<=index<count<=4096 or table+count*4>size:raise ValueError("Version ordinal absent")
    rva=struct.unpack("<I",get(table+index*4,4))[0]
    if not rva or export<=rva<export+n:raise ValueError("Version export forwarded or absent")
    raw=get(rva,8);major,minor,build,qfe=struct.unpack("<4H",raw)
    if not 1<=major<=9 or minor>99 or not 1000<=build<=32767:raise ValueError("Unrecognized kernel version record")
    if get(rva,8)!=raw:raise ValueError("Kernel version changed during read")
    return {"major":major,"minor":minor,"build":build,"qfe_raw":qfe,"source":"live_kernel_export_324"}
