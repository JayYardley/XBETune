"""Strict local links between linear surface descriptors and kernel allocations.

The size relationship is evidence for a controlled hypothesis, not proof of
buffer ownership or of successful memory allocation at runtime.
"""
from dataclasses import dataclass
from .disasm import parse_imm,parse_mem
from .surface_layout import align

@dataclass(frozen=True)
class Allocation:
    ordinal:int
    call:int
    site:dict
    args:tuple

    def permits(self,size,ram_mb):
        if not 0<size<=min(16*1024*1024,ram_mb*1024*1024//8):return False
        if self.ordinal==165:return True
        return self.fits_window(size)

    def fits_window(self,size):
        """Check the explicit request window, not available physical memory."""
        if not 0<size<=0xffffffff:return False
        if self.ordinal==165:return True
        if self.ordinal!=166 or len(self.args)!=5:return False
        _,low,high,alignment,protect=self.args
        if alignment and alignment&(alignment-1):return False
        alignment=max(4096,alignment)
        return low<=high and align(low,alignment)+align(size,4096)-1<=high

def adjacent_allocation(xbe,res,fn,stores):
    """Require the next instructions to be the exact argument pushes and
    a direct indirect-call through a recognised kernel thunk. No branch,
    intervening computation, register forwarding or guessed allocator ABI.
    """
    fi=res.funcs.get(fn)
    if not fi:return None
    calls={va:ordinal for va,ordinal,_ in fi.kernel_calls if ordinal in (165,166)}
    if not calls:return None
    insns=res.disasm_function(fn)
    i=stores[-1].end+1
    if i<=0 or i>=len(insns):return None
    # The store indexes come from the exact same decoded function.
    args=[];start=i
    while i<len(insns) and i-start<8:
        va,n,m,o=insns[i]
        if m=="nop":
            i+=1;continue
        if m=="push":
            v=parse_imm(o)
            if v is None:return None
            args.append((va,n,v))
            i+=1;continue
        if m!="call" or va not in calls:return None
        ordinal=calls[va]
        from .allocation_lifetime import exact_call
        if not exact_call(xbe,insns[i],ordinal):return None
        # Refuse a disassembly gap between descriptor and allocation.
        if any(insns[q-1][0]+insns[q-1][1]!=insns[q][0] for q in range(start,i+1)):return None
        if len(args)!=(1 if ordinal==165 else 5):return None
        mem=parse_mem(o)
        if not mem or mem[0] is not None or mem[1] is not None:return None
        if xbe.kernel_imports.get(mem[3]&0xffffffff)!=ordinal:return None
        if any(insns[q][0] in res.branch_destinations for q in range(start,i+1)):return None
        addr,size,value=args[-1]
        if size!=5 or value!=stores[-1].value:return None
        return Allocation(ordinal,va,{"insn_va":addr,"insn_len":size,"imm":value,"imm_va":addr+1},tuple(v for _,_,v in reversed(args)))
    return None


def checked_layouts(xbe,res):
    """Cache bounded exact-original descriptors on the analysis object.

    The analysis object is original-relative. Never reuse it for another
    executable instance. Branch targets and original bytes are checked.
    """
    from .research_patch import _checked_immediate
    from bisect import bisect_right
    cache=getattr(res,"_checked_allocation_layouts",None)
    if cache is not None and cache[0] is xbe:return cache[1]
    rows=[]
    branches=sorted(getattr(res,"branch_destinations",()))
    for fn,stores,bpp,alignments,end in getattr(res,"surface_layouts",())[:256]:
        if len(stores)!=4 or not all(_checked_immediate(xbe,s.site) for s in stores):continue
        start=stores[0].site["insn_va"];i=bisect_right(branches,start)
        if i<len(branches) and branches[i]<end:continue
        if len({s.site["imm_va"] for s in stores})!=4:continue
        alloc=adjacent_allocation(xbe,res,fn,stores)
        if alloc and not _checked_immediate(xbe,alloc.site):alloc=None
        rows.append((fn,stores,bpp,alignments,end,alloc))
    try:res._checked_allocation_layouts=(xbe,rows)
    except AttributeError:pass
    return rows

def effective(xbe,site,recipes):
    """An exact original-relative immediate, or unknown on overlapping edits."""
    import struct
    va=site["imm_va"];old=struct.pack("<I",site["imm"])
    if xbe.read_va(va,4)!=old:return None
    overlaps=[r for r in recipes if r.va<va+4 and va<r.va+len(r.new)]
    if not overlaps:return site["imm"]
    if len(overlaps)!=1:return None
    r=overlaps[0]
    if r.va!=va or r.expected!=old or len(r.new)!=4:return None
    return struct.unpack("<I",r.new)[0]

def preflight(xbe,res,recipes):
    """Do not allow internally inconsistent known linear descriptor edits.

    Even the adjacency link is only a hypothesis, so enforce size coherence,
    never infer ownership, resize arbitrary heaps or mandate changes to
    unrelated GPU surfaces. Unknown edits to the recognized fields fail closed.
    """
    errors=[]
    if not getattr(res,"surface_layouts",()):return errors
    for fn,stores,bpp,alignments,end,alloc in checked_layouts(xbe,res):
        sites=[s.site for s in stores]+([alloc.site] if alloc else [])
        if not any(r.va<s["imm_va"]+4 and s["imm_va"]<r.va+len(r.new) for r in recipes for s in sites):continue
        raw=[effective(xbe,s,recipes) for s in sites]
        if any(v is None for v in raw):
            errors.append("Recognized surface layout has an ambiguous overlapping edit.");continue
        vals=[]
        for s,n in zip(stores,raw):
            if s.chain:
                for op,v in s.chain.ops:
                    n=n*v if op=="mul" else n+v
                    if not 0<=n<=0x7fffffff:break
            vals.append(n)
        w,h,pitch,size=vals
        if not (0<w<=4096 and 0<h<=4096 and pitch>0 and size==pitch*h
                and pitch in {align(w*bpp,a) for a in alignments} and size<=0x7fffffff):
            errors.append("Recognized linear descriptor requires coherent width, height, pitch and byte count.");continue
        if alloc and (raw[-1]!=size or not alloc.fits_window(raw[-1])):
            errors.append("Adjacent matched allocation must retain descriptor byte count and fit its original physical request window.")
    return list(dict.fromkeys(errors))

def gpu_links(xbe,res):
    """Same-function and exact original dimension/pitch/format matches only.

    These are stronger leads than global dimension equality, but still no
    pointer-to-DMA ownership proof. Report counts, not addresses.
    """
    from .nv2a_dependencies import Inventory
    inv=getattr(res,"nv2a_inventory",None)
    if not isinstance(inv,Inventory):return {"descriptor_matches":0,"allocation_matches":0,"ambiguous_matches":0}
    counts={"descriptor_matches":0,"allocation_matches":0,"ambiguous_matches":0}
    rows=checked_layouts(xbe,res)
    for start,end,_,layout in inv.runs:
        if not layout or layout["layout"]!=1 or layout["aa"]!=0 or layout["x"] or layout["y"]:continue
        matches=[]
        for fn,stores,bpp,alignments,desc_end,alloc in rows:
            fi=res.funcs.get(fn)
            if not fi or not fn<=start<end<=fn+fi.size:continue
            w,h,pitch,size=(s.value for s in stores)
            if (w,h)!=(layout["width"],layout["height"]):continue
            if any((bpp,pitch)==(layout[role+"_bpp"],layout[role+"_pitch"]) for role in ("color","depth")):
                matches.append(alloc)
        if len(matches)>1:counts["ambiguous_matches"]+=1
        elif matches:
            counts["descriptor_matches"]+=1
            counts["allocation_matches"]+=int(matches[0] is not None)
    return counts

def clean_gpu_links(v):
    if not isinstance(v,dict):return None
    keys=("descriptor_matches","allocation_matches","ambiguous_matches")
    if any(type(v.get(k))!=int or not 0<=v[k]<=1024 for k in keys):return None
    if v["allocation_matches"]>v["descriptor_matches"] or v["descriptor_matches"]+v["ambiguous_matches"]>1024:return None
    return {k:v[k] for k in keys}
