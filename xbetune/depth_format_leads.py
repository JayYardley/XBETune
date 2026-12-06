"""Conservative local format-writer evidence for optimized Xbox D3D callers.

A checked stack field is not proof that a smaller format is compatible.
Record all recognized original writers and readback stores. No automatic
writes, no blind global format changes, no claim of stencil absence.
"""
import struct,re
from .budget import video_bytes
from .render_dependencies import inventory,compatibility
MAX_BYTES=32*1024*1024
MAX_LEADS=32
MAX_REFS=128
# This reviewed LTCG request family loads a DWORD global into ECX, stores
# it in the auto-depth field of a 17-DWORD stack parameter block, pushes
# its address, sets EAX=0x40 and ECX=output slot. The request then contains
# the known 0x11 sampling field before a direct call.
LOAD=re.compile(rb"\x8b\x0d(.{4}).{0,48}?\x89\x4c\x24\x48\x52\xb9(.{4})\xb8\x40\x00\x00\x00.{0,90}?\xc7\x44\x24\x38\x11\x00\x00\x00.{0,32}?\xe8(.{4})",re.S)
FORMATS={0x2a:(4,8),0x2b:(4,8),0x2c:(2,0),0x2d:(2,0),0x2e:(4,8),0x2f:(4,8),0x30:(2,0),0x31:(2,0)}
def u(b):return struct.unpack("<I",b)[0]
def estimate(width,height,old,new,*,samples=1):
    if type(width)!=int or type(height)!=int or not 1<=width<=4096 or not 1<=height<=4096 or old not in FORMATS or new not in FORMATS or samples not in (1,2,4,9):
        raise ValueError("Unsupported depth estimate")
    a,b=FORMATS[old],FORMATS[new]
    return {"source_format":old,"target_format":new,"source_bpp":a[0],"target_bpp":b[0],
            "nominal_saving_bytes":max(0,width*height*(a[0]-b[0])*samples),
            "estimated_aligned_saving_bytes":max(0,round(video_bytes(width,height,depth_bpp=a[0],msaa=samples)["depth"]-video_bytes(width,height,depth_bpp=b[0],msaa=samples)["depth"])),
            "stencil_removed":bool(a[1] and not b[1]),"qualified":False}
def inspect(x,res,*,target=(1280,720),cancel=lambda:False):
    result={"leads":[],"truncated":False,"patch_eligible":False}
    buffers=[];total=0;groups={};cache={}
    def ins(at,n,m):
        if at not in cache:cache[at]=res.disasm_function(at)
        return any(v[:3]==(at,n,m) for v in cache[at])
    for sec in getattr(x,"sections",()):
        if cancel():result["truncated"]=True;return result
        if not sec.executable or not sec.flags&2:continue
        size=min(sec.vsize,sec.raw_size);total+=size
        if total>MAX_BYTES:result["truncated"]=True;return result
        raw=x.read_va(sec.vaddr,size) or b""
        buffers.append((sec.vaddr,raw))
        for m in LOAD.finditer(raw):
            if cancel():result["truncated"]=True;return result
            glob=u(m.group(1));out=u(m.group(2));at=sec.vaddr+m.start();call=sec.vaddr+m.end()-5
            dest=call+5+struct.unpack("<i",m.group(3))[0]
            gs,os,ds=(x.section_of_va(v) for v in (glob,out,dest))
            if glob%4 or out%4 or glob==out or not gs or not gs.writable or not gs.flags&2 or not os or not os.writable or not ds or not ds.executable or not ds.flags&2:continue
            if not ins(at,6,"mov") or not ins(call,5,"call"):continue
            target_ins=res.disasm_function(dest)
            if not target_ins or target_ins[0][0]!=dest or not any(v[2]=="ret" and v[3] in ("4","0x4") for v in target_ins):continue
            # Narrow exact stack-field shape; require decoded boundary of
            # the actual store, not just its occurrence inside another op.
            store=at+m.group().index(b"\x89\x4c\x24\x48")
            if not ins(store,4,"mov"):continue
            groups.setdefault((glob,dest),[]).append({"load_va":at,"stack_store_va":store,"device_call_va":call})
            if len(groups)>MAX_LEADS:result["truncated"]=True;return result
    for (glob,dest),sites in sorted(groups.items()):
        if cancel():result["truncated"]=True;return result
        literal=struct.pack("<I",glob);refs=[];unknown=[];writers=[];readbacks=[];loads={v["load_va"]+2 for v in sites}
        for base,raw in buffers:
            start=0
            while (i:=raw.find(literal,start))>=0:
                start=i+1;va=base+i;refs.append(va)
                if len(refs)>MAX_REFS:break
                if va in loads:continue
                if i>=2 and raw[i-2:i]==b"\xc7\x05" and i+8<=len(raw) and ins(va-2,10,"mov"):
                    writers.append({"instruction_va":va-2,"immediate_va":va+4,"format":u(raw[i+4:i+8])})
                elif i>=1 and raw[i-1]==0xa3 and ins(va-1,5,"mov"):
                    readbacks.append(va-1)
                else:unknown.append(va)
            if len(refs)>MAX_REFS:break
        if len(refs)>MAX_REFS:result["truncated"]=True;continue
        if not writers or len(writers)>16 or len({v["format"] for v in writers})!=1:continue
        fmt=writers[0]["format"]
        if fmt not in FORMATS:continue
        observed=inventory(res)
        warnings=compatibility({"AutoDepthStencilFormat":fmt},{"AutoDepthStencilFormat":0x2c},observed)
        result["leads"].append({"global_va":glob,"device_target_va":dest,"request_sites":sites,
             "explicit_writers":writers,"readback_store_vas":readbacks,"unclassified_literal_reference_vas":unknown,
             "literal_reference_coverage_complete":not unknown,"format":fmt,
             "d16_estimate":estimate(*target,fmt,0x2c),"dependency_warnings":warnings,
             "stencil_absence_verified":False,"runtime_format_verified":False,"patch_eligible":False})
    return result
