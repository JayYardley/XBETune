"""Evidence-gated experiments for engine-specific graphics and timing.
Unknown ABI or ambiguous storage must not be silently patched.
"""
from __future__ import annotations
import math
import struct
from fractions import Fraction
from .runtime_graphics import Code,u32,_space,_rel32
from .patch import Recipe,PatchError
from .plan import PlanOptions,build_plan,plan_recipes

def direct_target(xbe,analysis,call):
    old=_space(xbe,call,5,executable=True)
    if old[0]!=0xe8 or not any(a==call and n==5 and m=="call" for a,n,m,_ in analysis.disasm_function(call)):
        raise PatchError("Not a verified decoded direct CALL")
    target=call+5+struct.unpack_from("<i",old,1)[0]
    _space(xbe,target,1,executable=True)
    return old,target

def stack_abi(analysis,target,bytes_to_pop):
    """Check discovered returns for the supported stack cleanup. Not a proof of ABI."""
    if target not in analysis.funcs:
        raise PatchError("Target must be a discovered function entry")
    returns=[ops.strip().lower() for _,_,m,ops in analysis.disasm_function(target) if m=="ret"]
    if not returns or any((int(o,0) if o else 0)!=bytes_to_pop for o in returns):
        raise PatchError("Unsupported or ambiguous callee stack cleanup")

def storage_check(xbe,analysis,va,n,exec=False,write=False):
    old=_space(xbe,va,n,executable=exec,writable=write)
    if any(va<f.va+f.size and f.va<va+n for f in analysis.funcs.values()):
        raise PatchError("Storage intersects a discovered function")
    if (any(va<=r<va+n for r in analysis.xrefs) or any(va<=r<va+n for r in getattr(analysis,"branch_destinations",()))
            or any(va<s+4 and s<va+n for s in xbe.kernel_imports) or va<=xbe.entry_point<va+n):
        raise PatchError("Storage is referenced or overlaps a kernel import")
    if old!=bytes(n) and (not exec or old[0] not in (0x90,0xcc) or old!=bytes([old[0]])*n):
        raise PatchError("Storage is not uniform unused padding")
    return old

def hook_recipes(xbe,analysis,call,cave,blob,category,storage=None,reads=()):
    old,target=direct_target(xbe,analysis,call)
    padding=storage_check(xbe,analysis,cave,len(blob),exec=True)
    spans=[(call,5),(cave,len(blob))]
    if cave<=target<cave+len(blob):raise PatchError("Storage overlaps callee")
    out=[]; key=f"{category}-{call:x}"
    if storage:
        va,new=storage
        before=storage_check(xbe,analysis,va,len(new),write=True)
        spans.append((va,len(new)))
        out.append(Recipe(key+"-data","Initialize diagnostic storage",va,before,new,category=category))
    for va,n in reads:
        _space(xbe,va,n,writable=True); spans.append((va,n))
    for i,(a,n) in enumerate(spans):
        for b,m in spans[i+1:]:
            if a<b+m and b<a+n:raise PatchError("Hook and storage spans overlap")
    deps=[r.id for r in out]
    code=Recipe(key+"-code",category+" generated wrapper",cave,padding,blob,category=category,depends_on=deps)
    out.extend((code,Recipe(key+"-hook","Redirect verified call",call,old,b"\xe8"+_rel32(call,cave),category=category,depends_on=[code.id])))
    return out

def retry_blob(cave,target,width=1280,height=720,buffers=1):
    """Supported adapter: stdcall HRESULT fn(PP*), 0x34-byte writable block.
    First attempt HD only for 640x480; retry exact original parameters on failure.
    Caller must verify safe reentry, no partial resources, ABI and enabled HD.
    """
    if (width,height)!=(1280,720) or buffers not in (1,2):
        raise PatchError("Only guarded 720p experiments are supported")
    c=Code(cave)
    # save callee-saved registers, reserve original 52-byte parameters
    c.emit(b"\x55\x89\xe5\x53\x56\x57\x83\xec\x34\x8b\x5d\x08\x85\xdb")
    c.jump(b"\x0f\x84","original")
    for off,val in ((0,640),(4,480)):
        c.emit(b"\x81\x7b"+bytes([off])+u32(val))
        c.jump(b"\x0f\x85","original")
    # copy original PP into private local stack buffer
    c.emit(b"\x89\xde\x89\xe7\xb9\x0d\x00\x00\x00\xfc\xf3\xa5")
    for off,val in ((0,width),(4,height),(12,buffers)):
        c.emit(b"\xc7\x43"+bytes([off])+u32(val))
    c.emit(b"\x53\xe8"+_rel32(cave+len(c.data)+1,target))
    c.emit(b"\x85\xc0")
    c.jump(b"\x0f\x89","finish")
    # restore original complete PP and retry once
    c.emit(b"\x89\xe6\x89\xdf\xb9\x0d\x00\x00\x00\xfc\xf3\xa5")
    c.label("original")
    c.emit(b"\x53\xe8"+_rel32(cave+len(c.data)+1,target))
    c.label("finish")
    c.emit(b"\x83\xc4\x34\x5f\x5e\x5b\x5d\xc2\x04\x00")
    return c.finish()

def retry_recipes(xbe,analysis,call,cave,buffers=1):
    _,target=direct_target(xbe,analysis,call)
    stack_abi(analysis,target,4)
    return hook_recipes(xbe,analysis,call,cave,retry_blob(cave,target,buffers=buffers),"device retry")

def timing_ratio(measured_mhz,nominal_mhz=733.333333):
    if not all(math.isfinite(n) and 1<=n<=10000 for n in (measured_mhz,nominal_mhz)):
        raise PatchError("Invalid measured or nominal CPU clock")
    f=Fraction(nominal_mhz/measured_mhz).limit_denominator(100000)
    return f.numerator,f.denominator

def clock_blob(cave,target,numerator,denominator):
    """Scale an unsigned EAX elapsed-cycle delta, not an absolute timestamp.
    Target must be a zero-argument scalar delta function; saturate on overflow.
    """
    if not 1<=numerator<=1000000 or not 1<=denominator<=1000000:
        raise PatchError("Clock scale out of range")
    c=Code(cave)
    c.emit(b"\xe8"+_rel32(cave,target))
    c.emit(b"\x52\x51\xb9"+u32(numerator)+b"\xf7\xe1\xb9"+u32(denominator)+b"\x39\xca")
    c.jump(b"\x0f\x83","saturate")
    c.emit(b"\xf7\xf1")
    c.jump(b"\xe9","done")
    c.label("saturate");c.emit(b"\xb8"+u32(0xffffffff))
    c.label("done");c.emit(b"\x59\x5a\xc3")
    return c.finish()

def clock_recipes(xbe,analysis,call,cave,measured,nominal):
    _,target=direct_target(xbe,analysis,call)
    stack_abi(analysis,target,0)
    return hook_recipes(xbe,analysis,call,cave,clock_blob(cave,target,*timing_ratio(measured,nominal)),"clock correction")

def heap_blob(cave,target,storage,sources):
    """Sample verified live free-byte DWORDs, retain current/min per pool."""
    c=Code(cave);c.emit(b"\x9c\x60")
    for i,source in enumerate(sources):
        c.emit(b"\xa1"+u32(source)+b"\xa3"+u32(storage+i*8)+b"\x3b\x05"+u32(storage+i*8+4))
        c.jump(b"\x0f\x83",f"next{i}")
        c.emit(b"\xa3"+u32(storage+i*8+4));c.label(f"next{i}")
    c.emit(b"\x61\x9d")
    c.emit(b"\xe9"+_rel32(cave+len(c.data),target))
    return c.finish()

def heap_recipes(xbe,analysis,call,cave,storage,sources):
    _,target=direct_target(xbe,analysis,call)
    if len(sources) not in (1,2) or len(set(sources))!=len(sources) or any(v%4 for v in [storage,*sources]):
        raise PatchError("One or two distinct aligned free-byte DWORDs required")
    initial=(bytes(4)+u32(0xffffffff))*len(sources)
    return hook_recipes(xbe,analysis,call,cave,heap_blob(cave,target,storage,sources),"heap telemetry",
                        (storage,initial),[(v,4) for v in sources])

def classify(name):
    n=(name or "").lower().replace("_","")
    if any(s in n for s in ("createdevice","resetdevice","d3ddevicereset")):return "device retry"
    if any(s in n for s in ("setrendertargetscale","setviewport","createrendertarget","createdepthstencilsurface")):return "render scaling"
    if any(s in n for s in ("settile","zcompression","zcomp","depthcompression","zbuffercompression")):return "GPU"
    if any(s in n for s in ("bink","movie","fmv","videodecode")):return "FMV"
    if any(s in n for s in ("rdtsc","cycledelta","elapsedcycles","getcycles","clockdelta")):return "clock correction"
    if any(s in n for s in ("heap","pool","alloc","present","swap")):return "heap telemetry"
    return None

def discover(result):
    """Discover named direct calls and unreferenced padding leads. Never certify runtime safety."""
    if result is None:return [],[]
    rows=[]
    for f in result.funcs.values():
        for call,target in f.calls:
            dest=result.funcs.get(target)
            category=classify(dest.name if dest else None)
            if category:
                rows.append((category,call,target,dest.name))
    # The existing cave scanner supplies address, size and section permissions.
    caves=[]
    for c in result.caves:
        if c.size>=16 and (c.exec_flag or c.writable):
            # cap checks to a bounded initial span; full generator validates exact length
            va=(c.va+3)&~3;n=min(c.size-(va-c.va),16)
            if n<16:continue
            try:storage_check(result.xbe,result,va,n,exec=c.exec_flag,write=not c.exec_flag)
            except PatchError:continue
            caves.append((va,c.size-(va-c.va),c.exec_flag,c.writable))
    return sorted(set(rows)),sorted(caves,key=lambda c:(not c[2],-c[1],c[0]))

def argument_recipe(xbe,analysis,call,index,expected,new,category):
    """Patch a verified contiguous push-imm32 argument at a named direct call.
    Index is zero-based stack order. No guessing through register/branch flows.
    """
    if category not in ("FMV","GPU","render scaling"):
        raise PatchError("Unsupported argument category")
    _,target=direct_target(xbe,analysis,call)
    f=analysis.funcs.get(target)
    if f is None or classify(f.name)!=category:
        raise PatchError("Target has no matching independently discovered symbol")
    if not 0<=index<=15:raise PatchError("Invalid argument index")
    ins=analysis.disasm_function(call)
    by_end={a+n:(a,n,m) for a,n,m,_ in ins}
    cursor=call
    for i in range(index+1):
        item=by_end.get(cursor)
        if item is None:raise PatchError("No contiguous argument setup")
        a,n,m=item
        if m!="push":raise PatchError("Unsupported non-push argument setup")
        cursor=a
    old=xbe.read_va(a,n)
    if n!=5 or old[0]!=0x68 or old[1:]!=u32(expected) or expected==new:
        raise PatchError("Selected argument is not the expected push imm32")
    return Recipe(f"{category}-arg-{a:x}",f"Reviewed {f.name} stack argument {index}",a+1,old[1:],u32(new),category=category)

def scaling_recipes(result,width,height):
    """Existing structural render-target / viewport analyzer, scoped to scaling rows."""
    if (width,height) not in ((640,480),(1280,720),(1920,1080)):
        raise PatchError("Unsupported target resolution")
    opts=PlanOptions(backbuffer=(width,height),viewport=(width,height),internal=(width,height),
                     scale_render_targets=True,scale_screen_floats=False,include_speculative=False)
    rows=build_plan(result,opts)
    # Select the analyzer's linked viewport/target findings only, not unrelated present parameters.
    finding_ids={f.id for f in result.findings if f.category in ("viewport_setup","render_target") and f.confidence!="speculative"}
    selected=[r for r in rows if r.finding_id in finding_ids and r.include]
    recs=plan_recipes(selected)
    if not recs:raise PatchError("No supported non-speculative viewport/render-target sites")
    return recs
