"""Recover fixed XY geometry in a narrow pretransformed quad submission.

The draw call ABI, texture coordinate animation and UI ownership are
independent. Never modify a general constant pool, UV, Z or RHW. This
inventory is a lead only, not permission to change every discovered quad.
"""
import math,re,struct
START=bytes.fromhex("6a188d4c240851")
END=re.compile(rb"\x8b\x42\x04\x50\x6a\x04\x6a\x06\xe8(.{4})")
STORE=re.compile(rb"\xc7\x44\x24(.) (.{4})".replace(b" ",b""),re.S)
MAX_LEADS=32
MAX_WINDOWS=256
MAX_SPAN=256
MAX_SECTION=32*1024*1024

def geometry(vertices):
    if len(vertices)!=4 or any(len(v)!=2 or not all(math.isfinite(q) and -8192<=q<=8192 for q in v) for v in vertices):return None
    (l,t),(r,t2),(l2,b),(r2,b2)=vertices
    if l!=l2 or r!=r2 or t!=t2 or b!=b2 or not 1<=r-l<=8192 or not 1<=b-t<=8192:return None
    return [l,t,r,b]

def proposals(rect,source,target):
    """Compare full-canvas sizing against position + uniform height scale."""
    if len(rect)!=4 or not all(type(v) in (int,float) and math.isfinite(v) for v in rect):raise ValueError("Invalid quad")
    if any(len(v)!=2 or any(type(q)!=int or not 1<=q<=8192 for q in v) for v in (source,target)):raise ValueError("Invalid canvas")
    l,t,r,b=rect
    if not l<r or not t<b:raise ValueError("Invalid quad extent")
    sx,sy=target[0]/source[0],target[1]/source[1]
    cx,cy=(l+r)/2*sx,(t+b)/2*sy
    w,h=(r-l)*sy,(b-t)*sy
    return {"canvas_scaled":[l*sx,t*sy,r*sx,b*sy],
            "height_scaled_about_mapped_center":[cx-w/2,cy-h/2,cx+w/2,cy+h/2],
            "position_only":[cx-(r-l)/2,cy-(b-t)/2,cx+(r-l)/2,cy+(b-t)/2],
            "patch_eligible":False}

def inspect(x,res,*,cancel=lambda:False):
    out={"leads":[],"truncated":False,"patch_eligible":False}
    total=0;windows=0
    for sec in getattr(x,"sections",()):
        if cancel():out["truncated"]=True;break
        if not sec.executable or not sec.flags&2:continue
        size=min(sec.vsize,sec.raw_size);total+=size
        if total>MAX_SECTION:out["truncated"]=True;break
        raw=x.read_va(sec.vaddr,size) or b""
        for m in re.finditer(re.escape(START),raw):
            windows+=1
            if cancel() or windows>MAX_WINDOWS or len(out["leads"])>=MAX_LEADS:
                out["truncated"]=True;return out
            start=m.start();end=END.search(raw,m.end(),min(len(raw),start+MAX_SPAN))
            if not end:continue
            va=sec.vaddr+start;call=sec.vaddr+end.end()-5
            dest=call+5+struct.unpack("<i",end.group(1))[0]
            ds=x.section_of_va(dest)
            if not ds or not ds.executable or not ds.flags&2:continue
            ins=res.disasm_function(va)
            by={v[0]:v for v in ins}
            required=[(va,2,"push"),(va+2,4,"lea"),(va+6,1,"push"),(call,5,"call")]
            if any(a not in by or by[a][1:3]!=(n,op) for a,n,op in required):continue
            # Exact contiguous decode; no control transfers or stack changes
            # after the initial stride/pointer pushes until draw arguments.
            span=[v for v in ins if va<=v[0]<=call]
            if not span or span[0][0]!=va or span[-1][0]!=call or any(a[0]+a[1]!=b[0] for a,b in zip(span,span[1:])):continue
            if any(mn.startswith("j") or mn in ("ret","retn","call","pop","push","leave","enter") for _,_,mn,_ in span[3:-4]):continue
            slots={}
            bad=False
            for s in STORE.finditer(raw,m.end(),end.start()):
                at=sec.vaddr+s.start();slot=s.group(1)[0]
                if at not in by or by[at][1:3]!=(8,"mov"):continue
                if slot in slots:bad=True;break
                slots[slot]=(at+4,struct.unpack("<f",s.group(2))[0])
            if bad:continue
            bases=[0x0c+i*24 for i in range(4)]
            if any(any(b+i not in slots for i in (0,4,8,12)) for b in bases):continue
            if any(slots[b+i][1]!=1.0 for b in bases for i in (8,12)):continue
            # Reject any other decoded write to XY/Z/RHW stack slots.
            # UV animation stores in the two trailing fields are allowed.
            xy_slots={b+i for b in bases for i in (0,4,8,12)}
            exact_stores={slots[s][0]-4 for s in xy_slots}
            from .disasm import split_ops,parse_mem
            for a,n,mn,ops in span[3:-4]:
                args=split_ops(ops)
                if not args:continue
                first=args[0]
                if "[" not in first or "esp" not in first:continue
                mem=parse_mem(first)
                if mem and mem[0]=="esp" and mem[1] is None and mem[3] in xy_slots and a not in exact_stores:
                    bad=True;break
            if bad:continue
            vertices=[(slots[b][1],slots[b+4][1]) for b in bases]
            rect=geometry(vertices)
            if rect is None:continue
            out["leads"].append({"setup_va":va,"draw_call_va":call,"draw_target_va":dest,
                "vertex_stride":24,"vertex_count":4,"rect_xyxy":rect,
                "xy_immediate_vas":[[slots[b][0],slots[b+4][0]] for b in bases],
                "z_rhw":[1.0,1.0],"coordinate_space":"fixed_pixel_hypothesis",
                "runtime_owner_verified":False,"patch_eligible":False})
    return out
