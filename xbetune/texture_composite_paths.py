"""Conditional render-texture to backbuffer presentation path.

Conventional Xbox stdcall APIs only. Track a single straight-line region
with named calls, literal arguments and fixed local slots. No alias/lifetime,
successful draw, shader semantics, or usable scaling path is proven.
"""
import struct,math
from collections import Counter
from .surface_provenance import slot,absolute_out
from .disasm import split_ops,parse_imm,branch_target
from .display_compatibility import COLOR,DEPTH

LIMIT=128
MAX_INSNS=4096
MAX_TOTAL=32768
EXPECTED={
 "D3DDevice_CreateImageSurface":("Width","Height","Format","ppBackBuffer"),
 "D3DDevice_CreateTexture":("Width","Height","Levels","Usage","Format","Pool","ppTexture"),
 "D3DTexture_GetSurfaceLevel2":("pThis","Level"),
 "D3DDevice_GetBackBuffer2":("BackBuffer",),
 "D3DDevice_GetBackBuffer":("BackBuffer","Type","ppBackBuffer"),
 "D3DDevice_SetRenderTarget":("pRenderTarget","pNewZStencil"),
 "D3DDevice_SetViewport":("pViewport",),
 "D3DDevice_SetTexture":("Stage","pTexture"),
 "D3DDevice_SetVertexShader":("Handle",),
 "D3DDevice_SetPixelShader":("Handle",),
 "D3DDevice_DrawVerticesUP":("PrimitiveType","VertexCount","pVertexStreamZeroData","VertexStreamZeroStride"),
 "D3DDevice_Swap":("Flags",),
 "D3DDevice_Present":("pSourceRect","pDestRect","pDummy1","pDummy2")}
KEYS=("render_textures","level_zero_views","render_to_texture","sampled_after_backbuffer_bind","quad_present_leads","literal_fullscreen_quad_leads","explicit_viewport_composite")

def api(res,t):
    sy=getattr(res,"symbols",{}).get(t)
    if not sy or sy.ltcg or sy.base not in EXPECTED:return None
    sig=sy.sig or {}
    return sy.base if sig.get("conv")=="stdcall" and tuple(v["name"] for v in sig.get("params",()))==EXPECTED[sy.base] else None

LINEAR_COLOR=(0x12,0x1e)

def geometry(x,va,count,stride,primitive,output,texture=None):
    # Fixed-function XYZRHW|TEX1: four vertices, strip, six floats.
    # Only file-backed non-writable data, not a guessed vertex declaration.
    if count!=4 or stride!=24 or primitive!=6 or not output:return None
    sec=x.section_of_va(va)
    if not sec or sec.executable or sec.writable or not sec.flags&2 or va+96>sec.vaddr+min(sec.vsize,sec.raw_size):return None
    raw=x.read_va(va,96)
    if raw is None or len(raw)!=96:return None
    verts=list(struct.iter_unpack("<6f",raw))
    if not all(math.isfinite(n) for v in verts for n in v):return None
    w,h=output
    # Xbox linear texture coordinates may be texel-valued. Recognize only
    # literal corners matching the known allocation, not an inferred sampler.
    uv=(1.,1.) if texture is None or texture[2] not in LINEAR_COLOR else tuple(map(float,texture[:2]))
    for offset in (0.,-.5):
        expected={(offset,offset):(0.,0.),(w+offset,offset):(uv[0],0.),
                  (offset,h+offset):(0.,uv[1]),(w+offset,h+offset):uv}
        if {v[:2] for v in verts}!=set(expected):continue
        if not all(v[4:]==expected[v[:2]] and 0<=v[2]<=1 and v[3]==1 for v in verts):continue
        # Diagonal shared by strip triangles; exclude self-crossing order.
        a,b=verts[1][:2],verts[2][:2]
        if a[0]==b[0] or a[1]==b[1]:continue
        return {"output_dimensions":list(output),"half_pixel_offset":offset,"normalized_uv_literals":uv==(1.,1.),
                "texel_uv_literals":uv!=(1.,1.),"vertex_va":va,"uv_extent":list(uv)}
    return None

def hud_geometry(x,va,count,stride,primitive,output):
    """Separate immutable XYZRHW|DIFFUSE rectangle, not an arbitrary UI mesh."""
    if count!=4 or stride!=20 or primitive!=6 or not output or type(va)!=int:return None
    sec=x.section_of_va(va)
    if not sec or sec.executable or sec.writable or not sec.flags&2 or va+80>sec.vaddr+min(sec.vsize,sec.raw_size):return None
    raw=x.read_va(va,80)
    if raw is None or len(raw)!=80:return None
    vs=list(struct.iter_unpack("<4fI",raw))
    if not all(all(math.isfinite(v) for v in row[:4]) and 0<=row[2]<=1 and row[3]==1 for row in vs):return None
    xs=sorted({v[0] for v in vs});ys=sorted({v[1] for v in vs})
    if len(xs)!=2 or len(ys)!=2 or {v[:2] for v in vs}!={(a,b) for a in xs for b in ys}:return None
    if not (0<=xs[0]<xs[1]<=output[0] and 0<=ys[0]<ys[1]<=output[1]):return None
    if vs[1][0]==vs[2][0] or vs[1][1]==vs[2][1]:return None
    if xs[1]-xs[0]>=output[0] and ys[1]-ys[0]>=output[1]:return None
    return {"vertex_va":va,"rect":[xs[0],ys[0],xs[1],ys[1]],"stride":20,"count":4}

def scan(x,res,*,hybrid=False):
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():raise ValueError("Analysis identity mismatch")
    funcs=getattr(res,"funcs",{});counts=Counter(dict.fromkeys(KEYS,0));rows=[];truncated=False;total=0
    if hybrid:counts["hybrid_viewport_composite"]=0
    if not isinstance(funcs,dict) or not callable(getattr(res,"disasm_function",None)):
        return {"counts":dict(counts),"rows":[],"truncated":True,"resize_authorized":False}
    output={ (f.data.get("width"),f.data.get("height")) for f in getattr(res,"findings",())
             if f.category=="resolution_setup" and f.data.get("linked") and
             all(type(f.data.get(k))==int and 1<=f.data[k]<=4096 for k in ("width","height"))}
    output=next(iter(output)) if len(output)==1 else None
    selected=[(va,f) for va,f in sorted(funcs.items()) if any(api(res,t)=="D3DDevice_CreateTexture" for _,t in f.calls)]
    if len(selected)>LIMIT:truncated=True
    def emit(kind,fn,va,**kw):
        nonlocal truncated
        if len(rows)>=LIMIT:truncated=True;return
        counts[kind]+=1;rows.append({"kind":kind,"function_va":fn,"call_va":va,**kw})
    for fn,f in selected[:LIMIT]:
        if f.size>MAX_INSNS*15:truncated=True;continue
        ins=res.disasm_function(fn)
        if len(ins)>MAX_INSNS or total+len(ins)>MAX_TOTAL:truncated=True;continue
        total+=len(ins)
        joins=set(getattr(res,"branch_destinations",()))
        joins.update(t for _,_,m,o in ins if m!="call" and (t:=branch_target(m,o)) is not None)
        regs={};slots={};args=[];arg_sites=[];arg_addrs=[];textures={};rendered=set();stores={};bound=None;sample=None;quad=None;fvf=None;pixel=None;prev=None
        view=None;inner={};depths={};depth_binding=None;depth_null=False;region_start=None
        hud_phase=0;hud=None
        def reset():
            nonlocal bound,sample,quad,fvf,pixel,view,depth_binding,depth_null,region_start,hud_phase,hud
            regs.clear();slots.clear();args.clear();arg_sites.clear();arg_addrs.clear();textures.clear();rendered.clear();stores.clear();inner.clear();depths.clear()
            bound=sample=quad=fvf=pixel=view=region_start=depth_binding=None;depth_null=False;hud_phase=0;hud=None
        def val(o):
            if o in ("eax","ebx","ecx","edx","esi","edi"):return regs.get(o)
            v=parse_imm(o)
            if v is not None:return ("imm",v)
            a=slot(x,o)
            return slots.get(a) if a is not None else None
        def imm(v):return v[1] if v and v[0]=="imm" else None
        for va,n,m,o in ins:
            if (prev is not None and prev!=va) or va in joins:reset()
            prev=va+n;p=split_ops(o)
            if m=="nop":continue
            if hud_phase and m not in ("push","call"):reset();continue
            if m=="mov" and len(p)==2 and not args:
                dst,src=p;v=val(src)
                if dst in ("eax","ebx","ecx","edx","esi","edi"):
                    regs.pop(dst,None)
                    if v is not None:regs[dst]=v
                    continue
                a=slot(x,dst,write=True)
                if a is not None:
                    # Overwriting a previously tracked handle loses identity.
                    if a in slots:reset();continue
                    if v is not None and v[0]=="imm":
                        stores[a]={"insn_va":va,"insn_len":n,"imm_va":va+n-4,"imm":v[1]}
                    elif v is not None:stores.pop(a,None);slots[a]=v
                    else:stores.pop(a,None)
                    continue
                reset();continue
            if m=="push" and len(p)==1 and len(args)<16:
                v=val(p[0]);args.append(v);arg_addrs.append(va)
                arg_sites.append({"insn_va":va,"insn_len":n,"imm_va":va+1,"imm":v[1]} if n==5 and v and v[0]=="imm" and parse_imm(p[0])==v[1] else None)
                continue
            if m!="call" or n!=5:reset();continue
            name=api(res,branch_target(m,o))
            if not name or len(args)!=len(EXPECTED[name]):reset();continue
            a=list(reversed(args));sites=list(reversed(arg_sites));start=arg_addrs[0] if arg_addrs else va
            args.clear();arg_sites.clear();arg_addrs.clear();regs.clear()
            current_stores=stores.copy();stores.clear()
            # Strict original UI sequence after scene composite. No extra GPU calls.
            if hybrid and hud_phase:
                if hud_phase==1 and name=="D3DDevice_SetVertexShader" and imm(a[0])==0x44:
                    hud_phase=2;continue
                if hud_phase==2 and name=="D3DDevice_DrawVerticesUP":
                    prim,count,ptr,stride=map(imm,a)
                    hud=hud_geometry(x,ptr,count,stride,prim,output)
                    if hud is not None:hud={**hud,"draw_call":va};hud_phase=3;continue
                if hud_phase!=3 or name not in ("D3DDevice_Present","D3DDevice_Swap"):
                    reset();continue
            if hybrid and name=="D3DDevice_SetTexture" and quad and quad[1] is not None and sample and pixel==0 and imm(a[0])==0 and imm(a[1])==0:
                hud_phase=1;continue
            if name=="D3DDevice_CreateTexture":
                w,h,levels,usage,fmt,pool=map(imm,a[:6]);out=absolute_out(x,a[6])
                if (type(w)!=int or type(h)!=int or not 1<=w<=4096 or not 1<=h<=4096
                    or levels!=1 or usage!=1 or fmt not in COLOR or out is None or out in slots):
                    reset();continue
                textures[va]=(w,h,fmt);slots[out]=("texture",va)
                if len(textures)==1:region_start=start
                inner[va]={"creation_sites":sites[:2],"draws":[],"bindings":0}
                emit("render_textures",fn,va,dimensions=[w,h],format=fmt,output_slot=out)
                sample=quad=None
            elif name=="D3DDevice_CreateImageSurface":
                w,h,fmt=map(imm,a[:3]);out=absolute_out(x,a[3])
                if (not textures or depths or type(w)!=int or type(h)!=int or not 1<=w<=4096 or not 1<=h<=4096 or fmt not in DEPTH or out is None or out in slots):
                    reset();continue
                depths[va]={"origin":va,"dimensions":[w,h],"format":fmt,"creation_sites":sites[:2],"output_slot":out}
                slots[out]=("depth",va);sample=quad=None
            elif name=="D3DTexture_GetSurfaceLevel2":
                if not a[0] or a[0][0]!="texture" or a[0][1] not in textures or imm(a[1])!=0:reset();continue
                regs["eax"]=("surface",a[0][1]);emit("level_zero_views",fn,va,origin=a[0][1])
            elif name in ("D3DDevice_GetBackBuffer","D3DDevice_GetBackBuffer2"):
                if imm(a[0])!=0:reset();continue
                if name.endswith("2"):regs["eax"]=("backbuffer",va)
                else:
                    out=absolute_out(x,a[2])
                    if out is None or out in slots:reset();continue
                    slots[out]=("backbuffer",va)
            elif name=="D3DDevice_SetRenderTarget":
                bound=a[0];sample=quad=view=None;depth_null=imm(a[1])==0
                depth_binding=depths.get(a[1][1]) if a[1] and a[1][0]=="depth" else None
                if bound and bound[0]=="surface" and bound[1] in textures:
                    inner[bound[1]]["bindings"]+=1
                    emit("render_to_texture",fn,va,origin=bound[1])
                elif not bound or bound[0]!="backbuffer":reset()
            elif name=="D3DDevice_SetViewport":
                base=absolute_out(x,a[0]);view=None;quad=None
                if base is not None and all(base+i*4 in current_stores and slot(x,f"dword ptr [{base+i*4:#x}]") is not None for i in range(6)):
                    fields=[current_stores[base+i*4] for i in range(6)]
                    vals=[v["imm"] for v in fields]
                    if vals[:2]==[0,0] and vals[4:]==[0,0x3f800000] and all(1<=v<=4096 for v in vals[2:4]):
                        view={"dimensions":vals[2:4],"sites":fields[2:4],"slot":base,"call_va":va}
            elif name=="D3DDevice_SetTexture":
                sample=quad=None
                if imm(a[0])==0 and bound and bound[0]=="backbuffer" and a[1] and a[1][0]=="texture" and a[1][1] in rendered:
                    sample=(a[1][1],va)
                    emit("sampled_after_backbuffer_bind",fn,va,origin=sample[0])
                # Other stages or opaque bindings may change sampling.
                elif imm(a[0])!=0:reset()
            elif name=="D3DDevice_SetVertexShader":
                fvf=imm(a[0]);quad=None
            elif name=="D3DDevice_SetPixelShader":
                pixel=imm(a[0]);quad=None
            elif name=="D3DDevice_DrawVerticesUP":
                primitive,count,ptr,stride=map(imm,a)
                if bound and bound[0]=="surface" and bound[1] in textures:
                    rendered.add(bound[1]);quad=None
                    inner[bound[1]]["draws"].append({"viewport":view,"depth_null":depth_null,"depth":depth_binding})
                elif sample and bound and bound[0]=="backbuffer" and count in (4,6) and type(stride)==int and 16<=stride<=128:
                    geo=geometry(x,ptr,count,stride,primitive,output,textures[sample[0]]) if type(ptr)==int and fvf==0x104 and pixel==0 else None
                    quad=(va,geo)
                else:quad=None
            elif name in ("D3DDevice_Present","D3DDevice_Swap"):
                if sample and quad and bound and bound[0]=="backbuffer":
                    emit("quad_present_leads",fn,va,origin=sample[0],texture_call=sample[1],draw_call=quad[0])
                    if quad[1] is not None:
                        emit("literal_fullscreen_quad_leads",fn,va,origin=sample[0],draw_call=quad[0],**quad[1])
                        origin=sample[0];info=inner[origin]
                        if len(textures)==1 and info["bindings"]==1 and len(info["draws"])==1 and depth_null and view and view["dimensions"]==list(output) and all(imm(v)==0 for v in a):
                            draw=info["draws"][0];iv=draw["viewport"]
                            depth=draw["depth"]
                            known_depth=(draw["depth_null"] and not depths) or (depth is not None and len(depths)==1 and depth["dimensions"]==list(textures[origin][:2]) and all(depth["creation_sites"]))
                            if known_depth and iv and iv["dimensions"]==list(textures[origin][:2]) and all(info["creation_sites"]):
                                emit("hybrid_viewport_composite" if hud_phase==3 else "explicit_viewport_composite",fn,va,origin=origin,creation_sites=info["creation_sites"],
                                    internal_viewport=iv,output_viewport=view,handle_slots=sorted(slots),
                                    region_start=region_start,output_dimensions=list(output),dimensions=list(textures[origin][:2]),format=textures[origin][2],
                                    geometry=quad[1],draw_call=quad[0],depth=depth,**({"hud_geometry":hud} if hud_phase==3 else {}))
                reset()
    return {"counts":dict(counts),"rows":rows,"truncated":truncated,"resize_authorized":False,
            "interpretation":"Conditional texture/level-zero view identity and literal geometry only; successful rendering, sampler semantics, native scaling and physical savings are unverified."}

def summary(x,res):
    r=scan(x,res)
    return {k:r[k] for k in ("counts","truncated","resize_authorized")}
