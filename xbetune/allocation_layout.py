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
        if len(args)!=(1 if ordinal==165 else 5):return None
        mem=parse_mem(o)
        if not mem or mem[0] is not None or mem[1] is not None:return None
        if xbe.kernel_imports.get(mem[3]&0xffffffff)!=ordinal:return None
        if any(insns[q][0] in res.branch_destinations for q in range(start,i+1)):return None
        addr,size,value=args[-1]
        if size!=5 or value!=stores[-1].value:return None
        return Allocation(ordinal,va,{"insn_va":addr,"insn_len":size,"imm":value,"imm_va":addr+1},tuple(v for _,_,v in reversed(args)))
    return None
