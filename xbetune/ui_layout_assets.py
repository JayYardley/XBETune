"""Bounded UI asset and coordinate-consumer leads. No asset writes.

Recognize a relocated indexed layout table only when the selector's bound,
stride, loader argument, file-backed records and decoded CALL agree.
External paths can be alias/archive members, never mandatory loose files.
A normalized quad lead is not a link to any particular sprite or UI asset.
"""
import re,struct
MAX_SECTION=32*1024*1024
MAX_ROWS=64
MAX_TABLES=32
MAX_PATHS=256
PATH=re.compile(rb"(?:\$\([A-Za-z0-9_]+\)/)?[A-Za-z0-9_ /\\.-]{1,180}\.(?:slf|layout|gui|menu|ui)\x00",re.I)
# Bounded unsigned modulo followed by a three-dword record and first
# dword loaded into EAX immediately before a two-stack-argument call.
TABLE=re.compile(rb"\xb8(.{4})\x99\x8b\xf0\x33\xf2\x2b\xf2\x33\xd2\x8b\xc1\x46\xf7\xf6\x6a\x01\x8d\x3c\x52\x8b\x54\x24\x10\xc1\xe7\x02\x8b\x87(.{4})\x52\xe8(.{4})",re.S)
LOADER=re.compile(rb"\x56\x6a\x00\x6a\x00\x68.{4}\x50\xe8.{4}\x8b\xf0\x83\xc4\x10\x85\xf6",re.S)
# FILD width and height, normalize four vertex pairs via independent
# x87 multiplications of interleaved stack fields.
QUAD=re.compile(rb"\xdb\x05(.{4})\x53\xdb\x05(.{4})\x33\xdb.{0,100}?\x33\xc0\xd9\xc1\x40\x83\xf8\x04\xd8\x4c\xc4\xfc\xd9\x5c\xc4\xfc\xd9\xc0\xd8\x0c\xc4\xd9\x1c\xc4\x7c\xe8\xdd\xd8",re.S)
def u(raw):return struct.unpack("<I",raw)[0]
def read(x,va,n):
    sec=x.section_of_va(va)
    if sec is None or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):return None
    raw=x.read_va(va,n)
    return raw if raw is not None and len(raw)==n else None
def decoded(res,va,n,mn):
    return any(a==va and size==n and op==mn for a,size,op,_ in res.disasm_function(va))
def path_at(x,va):
    sec=x.section_of_va(va)
    if sec is None or not sec.flags&2:return None
    size=min(192,sec.vaddr+min(sec.vsize,sec.raw_size)-va)
    if size<=0:return None
    raw=read(x,va,size)
    if raw is None:return None
    m=PATH.match(raw)
    if not m:return None
    return m.group()[:-1].decode("ascii")
def inspect(x,res,*,cancel=lambda:False):
    result={"schema":"xbetune-ui-layout-assets-v1","external_layout_paths":[],"indexed_layout_tables":[],
            "normalized_quad_leads":[],"truncated":False,"patch_eligible":False}
    total=0;paths={}
    for sec in getattr(x,"sections",()):
        if cancel():result["truncated"]=True;break
        if not sec.flags&2:continue
        size=min(sec.vsize,sec.raw_size);total+=size
        if total>MAX_SECTION:result["truncated"]=True;break
        raw=read(x,sec.vaddr,size)
        if not raw:continue
        for m in PATH.finditer(raw):
            if len(paths)>=MAX_PATHS:result["truncated"]=True;break
            # A complete NUL-terminated string, not suffix of a longer path.
            if m.start() and raw[m.start()-1]>=32 and raw[m.start()-1]<=126:continue
            va=sec.vaddr+m.start();path=m.group()[:-1].decode("ascii")
            paths[va]={"path":path,"string_va":va,"required_loose_file":False,
                       "alias_or_archive_possible":True}
        if not sec.executable:continue
        for m in TABLE.finditer(raw):
            if cancel():result["truncated"]=True;break
            count=u(m.group(1))+1;base=u(m.group(2));call=sec.vaddr+m.end()-5
            loader=call+5+struct.unpack("<i",m.group(3))[0]
            if not 2<=count<=MAX_ROWS or base%4:continue
            if not decoded(res,call,5,"call") or not decoded(res,call-7,6,"mov"):continue
            body=read(x,loader,32)
            if not body or not LOADER.match(body):continue
            data=read(x,base,count*12)
            if data is None:continue
            rows=[]
            for i,(ptr,a,b) in enumerate(struct.iter_unpack("<3I",data)):
                path=path_at(x,ptr)
                if path is None:break
                rows.append({"index":i,"path":path,"string_va":ptr,"opaque_values":[a,b]})
            if len(rows)!=count:continue
            if len(result["indexed_layout_tables"])>=MAX_TABLES:result["truncated"]=True;break
            result["indexed_layout_tables"].append({"table_va":base,"selector_va":sec.vaddr+m.start(),
                    "loader_call_va":call,"loader_va":loader,"stride_bytes":12,"rows":rows,
                    "runtime_selected_row_verified":False,"patch_eligible":False})
        for m in QUAD.finditer(raw):
            if len(result["normalized_quad_leads"])>=MAX_TABLES:result["truncated"]=True;break
            w,h=map(u,m.groups());va=sec.vaddr+m.start()
            ws,hs=x.section_of_va(w),x.section_of_va(h)
            if w==h or w%4 or h%4 or not ws or not hs or not ws.writable or not hs.writable:continue
            if not decoded(res,va,6,"fild") or not decoded(res,va+7,6,"fild"):continue
            result["normalized_quad_leads"].append({"instruction_va":va,"width_global_va":w,"height_global_va":h,
                "vertex_count":4,"coordinate_pair_stride":8,"runtime_ui_owner_verified":False,
                "patch_eligible":False})
    result["external_layout_paths"]=list(paths.values())
    result["note"]="Layout names and normalized geometry are distinct leads. Inspect original assets and runtime consumers before editing a sprite. Unresolved aliases are advisory only."
    return result
