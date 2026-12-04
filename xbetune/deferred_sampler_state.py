"""Reviewed exact fastcall sampler cache transaction, without GPU drawing.

Only a complete bounded straight-line setter with static dirty storage is
accepted. The partial legacy OOVPA is never sufficient. No cache writes
are emitted by this wrapper; the original setter handles bookkeeping.
"""
import struct
from .patch import PatchError
from .runtime_graphics import u32,_rel32
from .deferred_render_state import span,build
from . import sampler_state_contract as C

NAME=C.NAME
# Narrow restore domains; no unknown flags or floats are passed to a setter.
FIELDS=((0,"address_u",3,(1,2,3,4,5)),(1,"address_v",3,(1,2,3,4,5)),
        (2,"address_w",3,(1,2,3,4,5)),(3,"mag_filter",2,(1,2,3,4,5)),
        (4,"min_filter",2,(1,2,3,4,5)),(5,"mip_filter",0,(0,1,2)),
        (7,"max_mip_level",0,tuple(range(16))),(8,"max_anisotropy",1,tuple(range(1,5))),
        (12,"color_op",2,tuple(range(1,27))),(16,"alpha_op",2,tuple(range(1,27))),
        (21,"texture_transform_flags",0,(0,1,2,3,4,0x101,0x102,0x103,0x104)))
N=len(FIELDS)
STATUS=48
ORIGINAL=52
MUTATED=ORIGINAL+4*N
RESTORED=MUTATED+4*N
SIZE=RESTORED+4*N
RESULTS={0:"not_attempted",1:"original_values_unsupported",2:"sampler_cache_normalized_and_restored",
         3:"sampler_normalization_mismatch_restored",4:"sampler_cache_restoration_mismatch",
         5:"sampler_dirty_mask_changed",6:"sampler_setter_body_changed"}

def decode(raw):
    """Accept only a complete proven subset of the mixed fastcall ABI.
    ECX=stage, EDX=type, stack argument=value, callee pops 4.
    No indirect dirty pointer, branch, call, unknown op or stack imbalance.
    """
    if not 25<=len(raw)<=96:raise PatchError("Unsupported sampler setter size")
    i=0;stack=[];seen=set();masks=dirty=cache=None
    def unique(k,prereq=()):
        if k in seen or not set(prereq)<=seen:raise PatchError("Unsupported sampler setter dataflow")
        seen.add(k)
    while i<len(raw):
        b=raw[i:]
        if b[0]==0x90:i+=1;continue
        if b[0] in (0x53,0x56,0x57):
            if "value" in seen or len(stack)>=3:raise PatchError("Unsupported sampler setter stack")
            stack.append(b[0]);i+=1;continue
        if b[0] in (0x5b,0x5e,0x5f):
            if not stack or stack.pop()+8!=b[0]:raise PatchError("Unsupported sampler setter stack")
            i+=1;continue
        if b.startswith(b"\x8b\x04\x95") and len(b)>=7:
            if "value" in seen:raise PatchError("Mask indexed by overwritten argument")
            unique("mask");masks=struct.unpack_from("<I",b,3)[0];i+=7;continue
        if b.startswith(b"\x09\x05") and len(b)>=6:
            unique("dirty",("mask",));dirty=struct.unpack_from("<I",b,2)[0];i+=6;continue
        if b.startswith(b"\xc1\xe1\x05"):
            unique("scale");i+=3;continue
        if b.startswith(b"\x03\xca"):
            if "value" in seen:raise PatchError("Index uses overwritten argument")
            unique("index",("scale",));i+=2;continue
        if b.startswith(b"\x8b\x54\x24") and len(b)>=4 and b[3]==4+4*len(stack):
            unique("value",("index",));i+=4;continue
        if b.startswith(b"\x89\x14\x8d") and len(b)>=7:
            unique("store",("index","value","dirty"));cache=struct.unpack_from("<I",b,3)[0];i+=7;continue
        if b==b"\xc2\x04\x00" and not stack and seen=={"mask","dirty","scale","index","value","store"}:
            return masks,dirty,cache
        raise PatchError("Unproved sampler setter instruction or return")
    raise PatchError("Incomplete sampler setter")

def contract(x,va,n):
    version=build(x);sec=x.section_of_va(va);raw=x.read_va(va,n)
    if not sec or not sec.executable or not sec.flags&2 or not raw or len(raw)!=n or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):
        raise PatchError("Sampler setter not file-backed")
    masks,dirty,cache=decode(raw)
    spans=[span(x,masks,22*4,write=False),span(x,dirty,4,write=True),span(x,cache,4*32*4,write=True)]
    if any(a<d and c<b for i,(a,b) in enumerate(spans) for c,d in spans[:i]):raise PatchError("Sampler spans overlap")
    rows=[]
    for canonical,name,desired,_ in FIELDS:
        index=C.index(version,canonical);mask=struct.unpack("<I",x.read_va(masks+4*index,4))[0]
        if not mask:raise PatchError("Sampler dirty mask is zero")
        rows.append({"name":name,"index":index,"slot":cache+4*index,"mask":mask,"desired":desired})
    return {"build":version,"setter":va,"body":raw.hex(),"mask_base":masks,"dirty":dirty,"cache_base":cache,"fields":rows}

def discover(x,res):
    if res.xbe.sha256()!=x.sha256():raise PatchError("Analysis identity differs")
    matches=[]
    for va,s in res.symbols.items():
        if s.base!=NAME or s.ltcg or not s.sig or s.sig.get("conv")!="fastcall":continue
        if tuple(p["name"] for p in s.sig.get("params",()))!=("Stage","Type","Value"):continue
        f=res.funcs.get(va)
        if not f:continue
        try:matches.append(contract(x,va,f.size))
        except (PatchError,ValueError,struct.error):continue
    if len(matches)!=1:raise PatchError("No unique complete static-dirty sampler setter")
    return matches[0]

def protected(cfg):
    v=cfg["sampler_contract"]
    return [(v["mask_base"],88),(v["dirty"],4),(v["cache_base"],512)]

def emit(c,state,apis,cfg,*,on_normalized=None):
    v=cfg["sampler_contract"];rows=v["fields"]
    def a(k):return u32(state+k)
    def put(k,n):c.emit(b"\xc7\x05"+a(k)+u32(n))
    def load(va):c.emit(b"\xa1"+u32(va))
    def save(k):c.emit(b"\xa3"+a(k))
    def jump(k):c.jump(b"\xe9",k)
    def jne(k):c.jump(b"\x0f\x85",k)
    def setval(row,k=None):
        if k is None:c.emit(b"\x68"+u32(row["desired"]))
        else:c.emit(b"\xff\x35"+a(k))
        c.emit(b"\x31\xc9\xba"+u32(row["index"])) # stage 0, type
        c.emit(b"\xe8"+_rel32(c.va+len(c.data),apis["sampler_deferred"]))
    body=bytes.fromhex(v["body"])
    for i,b in enumerate(body):
        c.emit(b"\x80\x3d"+u32(v["setter"]+i)+bytes([b]));jne("sam_body_changed")
    for row in rows:
        c.emit(b"\x81\x3d"+u32(v["mask_base"]+4*row["index"])+u32(row["mask"]));jne("sam_mask_changed")
    for i,row in enumerate(rows):
        load(row["slot"]);save(ORIGINAL+4*i)
        for allowed in FIELDS[i][3]:
            c.emit(b"\x3d"+u32(allowed));c.jump(b"\x0f\x84","sam_ok_"+str(i))
        put(STATUS,1);jump("sam_done")
        c.label("sam_ok_"+str(i))
    for row in rows:setval(row)
    for i,row in enumerate(rows):load(row["slot"]);save(MUTATED+4*i)
    if on_normalized is not None:
        for i,row in enumerate(rows):
            c.emit(b"\x81\x3d"+a(MUTATED+4*i)+u32(row["desired"]));jne("sam_callback_skip")
        on_normalized()
        c.label("sam_callback_skip")
    for i,row in reversed(list(enumerate(rows))):setval(row,ORIGINAL+4*i)
    for i,row in enumerate(rows):load(row["slot"]);save(RESTORED+4*i)
    for i in range(N):
        load(state+RESTORED+4*i);c.emit(b"\x3b\x05"+a(ORIGINAL+4*i));jne("sam_failed")
    put(STATUS,2)
    for i,row in enumerate(rows):
        c.emit(b"\x81\x3d"+a(MUTATED+4*i)+u32(row["desired"]));jne("sam_mut_failed")
    jump("sam_done")
    for label,code in (("sam_mut_failed",3),("sam_failed",4),("sam_mask_changed",5),("sam_body_changed",6)):
        c.label(label);put(STATUS,code);jump("sam_done")
    c.label("sam_done")

def summarize(raw,allocation):
    if len(raw)!=SIZE:raise PatchError("Incomplete sampler cache sample")
    status=struct.unpack_from("<I",raw,STATUS)[0]
    old,mut,new=(struct.unpack_from("<"+str(N)+"I",raw,k) for k in (ORIGINAL,MUTATED,RESTORED))
    desired=tuple(f[2] for f in FIELDS)
    valid=all(v in f[3] for v,f in zip(old,FIELDS))
    if (status not in RESULTS or (status in (0,5,6) and any(old+mut+new))
        or (status==1 and (any(mut+new) or valid))
        or (status in (2,3,4) and not valid)
        or (status in (2,3) and old!=new) or (status==2 and mut!=desired)
        or (status==3 and mut==desired) or (status==4 and old==new)):
        raise PatchError("Invalid sampler cache observation")
    return {**allocation,"sampler_status":RESULTS[status],"fields":[f[1] for f in FIELDS],
            "normalized_cache_values_matched":mut==desired if status in (2,3,4) else None,
            "selected_cache_values_restored":old==new if status in (2,3,4) else None,
            "gpu_state_verified":False,"sampler_state_verified":False,"all_graphics_state_restored_verified":False,
            "restart_recommended":status==4,"draw_performed":False}
