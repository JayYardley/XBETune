"""Mode-aware viewport and coordinate mapping research.

Geometry is independent of camera projection, input and display scanout.
Recognize pointer-backed rectangular layouts from guarded camera consumers.
Do not modify viewport records or offsets until downstream roles are proven.
"""
import math,struct
from .disasm import parse_mem,split_ops

MAX_LAYOUTS=64

def _rect(rect):
    if len(rect)!=4 or any(type(v)!=int for v in rect):raise ValueError("Invalid rectangle")
    x,y,w,h=rect
    if not (0<=x<=8192 and 0<=y<=8192 and 0<w<=8192 and 0<h<=8192 and x+w<=8192 and y+h<=8192):
        raise ValueError("Invalid rectangle extent")
    return x,y,w,h

def project(rect,nx,ny):
    """Normalized device coordinates (+Y up) to viewport pixels."""
    x,y,w,h=_rect(rect)
    if not math.isfinite(nx) or not math.isfinite(ny):raise ValueError("Nonfinite coordinate")
    return x+(nx+1)*w/2,y+(1-ny)*h/2

def unproject(rect,sx,sy):
    x,y,w,h=_rect(rect)
    if not math.isfinite(sx) or not math.isfinite(sy):raise ValueError("Nonfinite coordinate")
    return 2*(sx-x)/w-1,1-2*(sy-y)/h

def remap(source,target,sx,sy):
    return project(target,*unproject(source,sx,sy))

def _read(x,va,n):
    data=x.read_va(va,n)
    return data if data is not None and len(data)==n else None

def _group(x,ptr,count,canvas):
    data=_read(x,ptr,count*28)
    if data is None:return None
    rows=[]
    for i in range(count):
        a,b,w,h,z0,z1,fov=struct.unpack_from("<4I3f",data,28*i)
        try:rect=_rect((a,b,w,h))
        except ValueError:return None
        if a+w>canvas[0] or b+h>canvas[1] or z0!=0 or z1!=1 or not math.isfinite(fov) or not 0<fov<math.pi:return None
        if any(a<c+cw and c<a+w and b<d+ch and d<b+h for c,d,cw,ch in rows):return None
        rows.append(rect)
    return rows

def inspect(res,ratios):
    """Narrow pointer-table lead: direct and indexed loads of the same
    camera record pointer, then width/height at +8/+12. All three layouts
    must be plausible and within an independently linked display canvas.
    No selector range, active mode or screen-only use is established.
    """
    x=res.xbe;out=[]
    sizes=sorted({(f.data.get("width"),f.data.get("height")) for f in res.findings
                  if f.category=="resolution_setup" and f.data.get("linked") and
                  all(type(f.data.get(k))==int and 0<f.data[k]<=8192 for k in ("width","height"))})
    for r in ratios:
        if r.get("source_fields")!=[8,12]:continue
        reg=r.get("source_register");direct=set();indexed=set()
        for va,n,m,ops in res.disasm_function(r["function_va"]):
            if va>=r["ratio_va"]:break
            if m!="mov":continue
            p=split_ops(ops)
            if len(p)!=2 or p[0]!=reg or not p[1].startswith("dword ptr "):continue
            mem=parse_mem(p[1])
            if not mem or mem[0] is not None:continue
            _,idx,scale,disp=mem
            if idx is None:direct.add(disp)
            elif scale==4:indexed.add(disp)
        for table in sorted(direct):
            if table not in indexed and table-4 not in indexed:continue
            data=_read(x,table,12)
            if data is None:continue
            ptrs=struct.unpack("<3I",data)
            if len(set(ptrs))!=3:continue
            for canvas in sizes:
                groups=[_group(x,p,n,canvas) for p,n in zip(ptrs,(1,2,4))]
                if any(g is None for g in groups):continue
                full=groups[0][0];a,b,w,h=full
                if 2*a+w!=canvas[0] or 2*b+h!=canvas[1] or not (a or b):continue
                # Require other layouts to sit within full-screen bounds,
                # and preserve the existing split layouts.
                if any(i<a or j<b or i+u>a+w or j+v>b+h for g in groups[1:] for i,j,u,v in g):continue
                row={"pointer_table_va":table,"function_va":r["function_va"],"canvas":list(canvas),
                     "layouts":[{"record_va":p,"viewports":[list(v) for v in g]} for p,g in zip(ptrs,groups)],
                     "full_screen_inset":list(full),"full_screen_center":list(project(full,0,0)),
                     "expanded_center":list(project((0,0,*canvas),0,0)),
                     "stale_origin_center_error":[a,b],"split_screen_layouts_present":True,
                     "selector_verified":False,"input_mapping_verified":False,"removal_eligible":False}
                if row not in out:out.append(row)
                if len(out)>=MAX_LAYOUTS:return {"layouts":out,"truncated":True,"runtime_verified":False}
    return {"layouts":out,"truncated":False,"runtime_verified":False}
