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
# Key comparison, value at token+0x84, integer conversion, global store.
CANVAS_FIELD=re.compile(rb"\x68(.{4})\x56\xe8(.{4})\x83\xc4\x08\x85\xc0\x75\x16\x81\xc6\x84\x00\x00\x00\x56\xe8(.{4})\x83\xc4\x04\xa3(.{4})\x5e\xc3",re.S)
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
def full_canvas_corners(raw,va,res):
    """Verify the four normalized corners in this narrow x87 quad family.

    Geometry coverage is independent of blend state, active target, viewport,
    texture sampling and runtime ownership. Do not authorize a patch from it.
    """
    init=raw[15:79]
    if len(init)!=64 or raw[79:81]!=b"\x33\xc0":return None
    values=[]
    for i in range(8):
        op=init[i*8:(i+1)*8]
        if op[:4]!=bytes((0xc7,0x44,0x24,4+4*i)):return None
        bits=u(op[4:])
        if bits not in (0,0x3f800000):return None
        if not decoded(res,va+15+8*i,8,"mov"):return None
        values.append(int(bits!=0))
    corners=[values[i:i+2] for i in range(0,8,2)]
    return corners if sorted(corners)==[[0,0],[0,1],[1,0],[1,1]] else None

def inspect(x,res,*,cancel=lambda:False):
    result={"schema":"xbetune-ui-layout-assets-v1","external_layout_paths":[],"indexed_layout_tables":[],
            "normalized_quad_leads":[],"truncated":False,"patch_eligible":False}
    total=0;paths={};buffers=[];fields=[]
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
        buffers.append((sec.vaddr,raw))
        for m in CANVAS_FIELD.finditer(raw):
            va=sec.vaddr+m.start();ptr=u(m.group(1));global_va=u(m.group(4))
            key=read(x,ptr,13)
            if key is None:continue
            key=key.split(b"\0",1)[0]
            if key not in (b"screenwidth",b"screenheight"):continue
            dest=x.section_of_va(global_va)
            if not dest or not dest.writable or not dest.flags&2 or global_va%4:continue
            cmp=va+6+5+struct.unpack("<i",m.group(2))[0]
            cv=va+25+5+struct.unpack("<i",m.group(3))[0]
            store=va+m.end()-m.start()-7
            if not decoded(res,va+6,5,"call") or not decoded(res,va+25,5,"call") or not decoded(res,store,5,"mov"):continue
            fields.append({"key":key.decode(),"parser_branch_va":va,"global_va":global_va,
                           "comparison_va":cmp,"conversion_va":cv,"store_va":store})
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
            corners=full_canvas_corners(m.group(),va,res)
            result["normalized_quad_leads"].append({"instruction_va":va,"width_global_va":w,"height_global_va":h,
                "extent_reader_vas":[va,va+7],"vertex_count":4,"coordinate_pair_stride":8,
                "normalized_corners":corners,"full_canvas_geometry":corners is not None,
                "effect_extent_lead":corners is not None,"runtime_ui_owner_verified":False,
                "blend_state_verified":False,"active_target_verified":False,
                "patch_eligible":False})
    result["declared_canvas_leads"]=[]
    # Adjacent branches of the same parser with matching callees. Literal
    # reference counts are not a complete alias or indirect-consumer graph.
    for h in fields:
        if h["key"]!="screenheight":continue
        for w in fields:
            if w["key"]!="screenwidth" or w["global_va"]==h["global_va"]:continue
            if w["parser_branch_va"]!=h["parser_branch_va"]+40:continue
            if (h["comparison_va"],h["conversion_va"])!=(w["comparison_va"],w["conversion_va"]):continue
            pair=[]
            for row in (w,h):
                needle=struct.pack("<I",row["global_va"])
                refs=[]
                for base,raw in buffers:
                    at=0
                    while (i:=raw.find(needle,at))>=0:
                        at=i+1;refs.append(base+i)
                        if len(refs)>=128:break
                    if len(refs)>=128:break
                pair.append({**row,"literal_reference_vas":refs,
                    "other_literal_reference_count":sum(v!=row["store_va"]+1 for v in refs)})
            result["declared_canvas_leads"].append({"fields":pair,"active_canvas_verified":False,
                    "patch_eligible":False,"note":"Parsed canvas fields are not automatically a rendering coordinate source."})
    from .pixel_quad import inspect as fixed_quad_inspect
    result["fixed_pixel_quad_leads"]=fixed_quad_inspect(x,res,cancel=cancel)
    from .float_extent import inspect as float_extent_inspect
    result["literal_float_extent_leads"]=float_extent_inspect(x,res,cancel=cancel)
    result["external_layout_paths"]=list(paths.values())
    result["note"]="Layout names and normalized geometry are distinct leads. Inspect original assets and runtime consumers before editing a sprite. Unresolved aliases are advisory only."
    return result


def locate_layouts(root,paths):
    """Find loose assets by full relative suffix after an unresolved alias.
    No archive extraction, writes, or requirement to have loose assets.
    """
    from pathlib import Path
    import os
    root=Path(root)
    if root.is_symlink() or not root.is_dir():raise ValueError("Expected ordinary extracted game directory")
    wanted={}
    for value in paths[:MAX_PATHS]:
        if not isinstance(value,str):continue
        value=value.replace("\\","/")
        m=re.match(r"^\$\([A-Za-z0-9_]+\)/",value)
        suffix=value[m.end():] if m else value
        parts=suffix.casefold().split("/")
        if len(parts)<2 or any(not q or q in (".","..") or ":" in q for q in parts):continue
        wanted[value]=("/".join(parts),[])
    count=0;truncated=False
    for base,dirs,names in os.walk(root,followlinks=False):
        dirs[:]=sorted(d for d in dirs if not (Path(base)/d).is_symlink())
        for name in sorted(names):
            count+=1
            if count>200000:truncated=True;break
            p=Path(base)/name
            if p.is_symlink() or not p.is_file():continue
            rel=p.relative_to(root).as_posix()
            low=rel.casefold()
            for suffix,matches in wanted.values():
                if len(matches)<8 and (low==suffix or low.endswith("/"+suffix)):
                    matches.append(rel)
        if truncated:break
    return {"paths":[{"reference":k,"matches":v[1],
                "status":"inventory_incomplete" if truncated else "unique_loose_suffix" if len(v[1])==1 else "ambiguous" if v[1] else "unresolved_or_archived"}
                for k,v in wanted.items()],
            "truncated":truncated,"patch_eligible":False}
