"""Exact deferred render-state cache contract and bounded reviewed transaction.

Xbox SDK state enums differ by build. Recognize only the complete known
fastcall setter body and explicit library version. Cache readback is not
GPU state readback. Never write cache/dirty words directly.
"""
import struct
from .patch import PatchError
from .runtime_graphics import u32,_rel32

NAME="D3DDevice_SetRenderState_Deferred"
# Cxbx XbConvert.cpp: 3911 lacks the ten simple-state entries 82..91;
# 5933 includes them. Restrict to these two explicitly documented builds.
FOG_INDEX={3911:82,5933:92}
FIELDS=(("fog_enable",0,(0,1)),("range_fog",5,(0,1)),
        ("wrap0",6,(0,0x10,0x1000,0x1010,0x100000,0x100010,0x101000,0x101010)),
        ("lighting",10,(0,1)),("specular",11,(0,1)))
N=len(FIELDS)
STATUS=48
ORIGINAL=52
MUTATED=ORIGINAL+4*N
RESTORED=MUTATED+4*N
SIZE=RESTORED+4*N
RESULTS={0:"not_attempted",1:"original_values_unsupported",2:"cache_normalized_and_restored",
         3:"normalization_mismatch_restored",4:"cache_restoration_mismatch",5:"dirty_mask_changed",6:"setter_body_changed"}
QUARANTINE=4

def build(x):
    libs=[l for l in getattr(x,"libs",()) if l.name.upper()=="D3D8"]
    if len(libs)!=1 or libs[0].debug_build or libs[0].build not in FOG_INDEX:
        raise PatchError("Deferred state contract requires an unambiguous supported retail D3D8 build")
    return libs[0].build

def span(x,va,n,*,write):
    if type(va)!=int or va<0x10000 or va%4 or va+n>0x80000000:raise PatchError("Invalid state span")
    s=x.section_of_va(va)
    if (not s or s.executable or not s.flags&2 or (write and not s.writable)
        or va+n>s.vaddr+min(s.vsize,s.raw_size) or len(x.read_va(va,n) or b"")!=n
        or any(va<a+4 and a<va+n for a in x.kernel_imports)):
        raise PatchError("State span is not verified preloaded data")
    return va,va+n

def contract(x,va):
    version=build(x);index=FOG_INDEX[version]
    sec=x.section_of_va(va);raw=x.read_va(va,21)
    if not sec or not sec.executable or not sec.flags&2 or not raw or len(raw)!=21:
        raise PatchError("Deferred setter not file-backed executable code")
    # mov eax,[ecx*4+maskbase]; or [dirty],eax;
    # mov [ecx*4+cachebase],edx; ret
    if raw[:3]!=b"\x8b\x04\x8d" or raw[7:9]!=b"\x09\x05" or raw[13:16]!=b"\x89\x14\x8d" or raw[20:]!=b"\xc3":
        raise PatchError("Deferred setter body differs from reviewed fastcall contract")
    masks,dirty,cache=struct.unpack_from("<I",raw,3)[0],struct.unpack_from("<I",raw,9)[0],struct.unpack_from("<I",raw,16)[0]
    spans=[span(x,masks+4*index,48,write=False),span(x,dirty,4,write=True),span(x,cache+4*index,48,write=True)]
    if any(a<d and c<b for i,(a,b) in enumerate(spans) for c,d in spans[:i]):raise PatchError("Deferred state and dirty spans overlap")
    rows=[]
    for name,offset,allowed in FIELDS:
        slot=cache+4*(index+offset);mask=struct.unpack("<I",x.read_va(masks+4*(index+offset),4))[0]
        if not mask:raise PatchError("Deferred state has no recognized dirty mask")
        rows.append({"name":name,"index":index+offset,"slot":slot,"mask":mask})
    return {"build":version,"setter":va,"dirty":dirty,"mask_base":masks,"cache_base":cache,"fields":rows}

def discover(x,res):
    if res.xbe.sha256()!=x.sha256():raise PatchError("Analysis identity differs")
    matches=[]
    for va,s in res.symbols.items():
        if s.base!=NAME or s.ltcg or not s.sig or s.sig.get("conv")!="fastcall":continue
        if tuple(p["name"] for p in s.sig.get("params",()))!=("State","Value"):continue
        f=res.funcs.get(va)
        if not f or f.size!=21:continue
        try:matches.append(contract(x,va))
        except (PatchError,ValueError,struct.error):continue
    if len(matches)!=1:raise PatchError("No unique exact deferred render-state setter")
    return matches[0]

def protected(cfg):
    v=cfg["render_contract"];i=FOG_INDEX[v["build"]]
    return [(v["mask_base"]+4*i,48),(v["dirty"],4),(v["cache_base"]+4*i,48)]

def emit(c,state,apis,cfg,*,on_normalized=None):
    v=cfg["render_contract"];rows=v["fields"]
    def a(k):return u32(state+k)
    def put(k,n):c.emit(b"\xc7\x05"+a(k)+u32(n))
    def load(va):c.emit(b"\xa1"+u32(va))
    def save(k):c.emit(b"\xa3"+a(k))
    def setval(row,k=None):
        c.emit(b"\xb9"+u32(row["index"]))
        c.emit(b"\x31\xd2" if k is None else b"\x8b\x15"+a(k))
        c.emit(b"\xe8"+_rel32(c.va+len(c.data),apis["render_deferred"]))
    # Recheck all borrowed setter bytes in the live image before invoking it.
    body=b"\x8b\x04\x8d"+u32(v["mask_base"])+b"\x09\x05"+u32(v["dirty"])+b"\x89\x14\x8d"+u32(v["cache_base"])+b"\xc3"
    for i in range(0,20,4):
        c.emit(b"\x81\x3d"+u32(v["setter"]+i)+body[i:i+4]);c.jump(b"\x0f\x85","rs_body_changed")
    c.emit(b"\x80\x3d"+u32(v["setter"]+20)+b"\xc3");c.jump(b"\x0f\x85","rs_body_changed")
    for row in rows:
        c.emit(b"\x81\x3d"+u32(v["mask_base"]+4*row["index"])+u32(row["mask"]));c.jump(b"\x0f\x85","rs_mask_changed")
    # Read all originals before any change. Only known bool/wrap values.
    for i,row in enumerate(rows):
        load(row["slot"]);save(ORIGINAL+4*i)
        for allowed in FIELDS[i][2]:
            c.emit(b"\x3d"+u32(allowed));c.jump(b"\x0f\x84","rs_ok_"+str(i))
        put(STATUS,1);c.jump(b"\xe9","rs_done")
        c.label("rs_ok_"+str(i))
    for row in rows:setval(row)
    for i,row in enumerate(rows):load(row["slot"]);save(MUTATED+4*i)
    if on_normalized is not None:
        for i in range(N):
            c.emit(b"\x83\x3d"+a(MUTATED+4*i)+b"\x00");c.jump(b"\x0f\x85","rs_callback_skip")
        on_normalized()
        c.label("rs_callback_skip")
    # Restore every requested setting via the original setter, including
    # dirty-state bookkeeping. No direct writes to library storage.
    for i,row in reversed(list(enumerate(rows))):setval(row,ORIGINAL+4*i)
    for i,row in enumerate(rows):load(row["slot"]);save(RESTORED+4*i)
    for i in range(N):
        load(state+RESTORED+4*i);c.emit(b"\x3b\x05"+a(ORIGINAL+4*i));c.jump(b"\x0f\x85","rs_failed")
    put(STATUS,2)
    for i in range(N):
        c.emit(b"\x83\x3d"+a(MUTATED+4*i)+b"\x00");c.jump(b"\x0f\x85","rs_mut_failed")
    c.jump(b"\xe9","rs_done")
    c.label("rs_mut_failed");put(STATUS,3);c.jump(b"\xe9","rs_done")
    c.label("rs_failed");put(STATUS,4);c.jump(b"\xe9","rs_done")
    c.label("rs_mask_changed");put(STATUS,5);c.jump(b"\xe9","rs_done")
    c.label("rs_body_changed");put(STATUS,6)
    c.label("rs_done")

def summarize(raw,allocation):
    if len(raw)!=SIZE:raise PatchError("Incomplete deferred state sample")
    status=struct.unpack_from("<I",raw,STATUS)[0]
    old=struct.unpack_from("<5I",raw,ORIGINAL);mut=struct.unpack_from("<5I",raw,MUTATED);new=struct.unpack_from("<5I",raw,RESTORED)
    if (status not in RESULTS or (status in (0,5,6) and any(old+mut+new))
        or (status==1 and (any(mut+new) or all(v in f[2] for v,f in zip(old,FIELDS))))
        or (status in (2,3,4) and not all(v in f[2] for v,f in zip(old,FIELDS)))
        or (status in (2,3) and old!=new) or (status==2 and any(mut))
        or (status==3 and not any(mut)) or (status==4 and old==new)):
        raise PatchError("Invalid deferred state observation")
    return {**allocation,"deferred_state_status":RESULTS[status],
            "selected_cache_values_restored":True if status in (2,3) else False if status==4 else None,
            "normalized_cache_values_matched":not any(mut) if status in (2,3,4) else None,
            "fields":[f[0] for f in FIELDS],"changed_original_values":sum(bool(v) for v in old) if status in (2,3,4) else None,
            "gpu_state_verified":False,"sampler_state_verified":False,"all_graphics_state_restored_verified":False,
            "restart_recommended":status==4,"draw_performed":False}
