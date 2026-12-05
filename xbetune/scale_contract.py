"""Strict original scale-call identity, without inferring actual raster."""
import struct
from . import scale_paths as S
from .engine_experiments import direct_target,stack_abi
from .patch import PatchError

FACTORS=(.875,.75)

def sites(x,res):
    if res.xbe.sha256()!=x.sha256():raise PatchError("Scale analysis identity differs")
    symbols=getattr(res,"symbols",{})
    possible={va for va,s in symbols.items() if getattr(s,"base","").startswith(("D3DDevice_SetBackBufferScale","D3DDevice_SetRenderTargetScale"))}
    if not possible:return []
    out=[];visited=0;seen=set()
    for fn,f in sorted(getattr(res,"funcs",{}).items()):
        for call,target in f.calls:
            visited+=1
            if visited>131072:raise PatchError("Scale call inventory truncated")
            if target not in possible:continue
            if call in seen or len(out)>=16 or S.name(res,target)!=S.SCALE:raise PatchError("Ambiguous scale API")
            if not fn<=call<=fn+f.size-5:raise PatchError("Scale call outside caller")
            if direct_target(x,res,call)[1]!=target:raise PatchError("Scale call identity differs")
            stack_abi(res,target,8)
            if any(call<v<call+5 for v in set(getattr(res,"xrefs",{}))|set(getattr(res,"branch_destinations",()))):
                raise PatchError("Referenced scale instruction interior")
            for va,n in ((call,5),(target,16)):
                sec=x.section_of_va(va)
                if not sec or not sec.flags&2 or not sec.executable or va+n>sec.vaddr+min(sec.vsize,sec.raw_size) or len(x.read_va(va,n) or b"")!=n:
                    raise PatchError("Scale call or target not preloaded")
            out.append((fn,call,target));seen.add(call)
    return sorted(out)

def unit_site(x,res):
    rows=sites(x,res)
    if len(rows)!=1:raise PatchError("Require unique original scale call")
    fn,call,target=rows[0]
    result=S.scan(x,res)
    if result["truncated"] or result["counts"]["scale_calls"]!=1 or result["counts"]["unit_scale_pairs"]!=1:
        raise PatchError("Require complete unit-scale literal evidence")
    ins=res.disasm_function(fn)
    i=next((i for i,v in enumerate(ins) if v[0]==call),-1)
    joins=set(getattr(res,"branch_destinations",()))
    joins.update(t for _,_,m,o in ins if m!="call" and (t:=S.branch_target(m,o)) is not None)
    if i<2 or S.literal_pair(x,ins,i,joins)!=[1.,1.]:raise PatchError("Scale arguments changed")
    start=ins[i-2][0]
    if any(start<v<call+5 for v in joins|set(getattr(res,"xrefs",{}))):raise PatchError("Referenced scale sequence interior")
    old=b"\x68"+struct.pack("<f",1.)
    if any(x.read_va(v[0],5)!=old for v in ins[i-2:i]):raise PatchError("Scale literal bytes differ")
    return {"function_va":fn,"call_va":call,"target_va":target,"argument_vas":[ins[i-1][0]+1,ins[i-2][0]+1],"sequence_span":(start,call+5)}
