"""Bounded straight-line integer dimension calculations.

No arbitrary constant replacement: a seed must feed an adjacent 32-bit
structure store through a short, reversible, overflow-free arithmetic chain.
The graphics interpretation remains a hypothesis.
"""
from dataclasses import dataclass
from .disasm import split_ops,parse_imm,parse_mem,branch_target

REGS={"eax","ebx","ecx","edx","esi","edi"}
MAX_LEADS=512
MAX_VALUE=0x7fffffff

@dataclass(frozen=True)
class Chain:
    start:int
    end:int
    seed_va:int
    seed_size:int
    seed:int
    reg:str
    base:str
    disp:int
    ops:tuple
    value:int

    def replacement(self,target):
        """Invert exactly, then replay every operation without overflow."""
        n=target
        for op,v in reversed(self.ops):
            if op=="mul":
                if n%v:return None
                n//=v
            else:n-=v
            if not 0<=n<=MAX_VALUE:return None
        seed=n
        for op,v in self.ops:
            n=n*v if op=="mul" else n+v
            if not 0<=n<=MAX_VALUE:return None
        return seed if n==target else None

def chain_at(insns,i):
    a,size,mn,ops=insns[i]
    parts=split_ops(ops)
    if mn!="mov" or len(parts)!=2 or parts[0] not in REGS or size!=5:return None
    reg=parts[0];seed=parse_imm(parts[1])
    if seed is None or not 1<=seed<=4096:return None
    value=seed;steps=[];j=i+1
    while j<len(insns) and j-i<=6:
        va,n,m,o=insns[j];pp=split_ops(o)
        if m=="mov" and len(pp)==2 and pp[1]==reg and "dword" in pp[0] and "[" in pp[0]:
            mem=parse_mem(pp[0])
            if mem and mem[1] is None and mem[0]!=reg:
                return Chain(i,j,a,size,seed,reg,mem[0] or "abs",mem[3],tuple(steps),value)
            return None
        if m=="nop":
            j+=1;continue
        if len(pp)<2 or pp[0]!=reg:return None
        v=parse_imm(pp[-1])
        if v is None:return None
        if m in ("shl","sal") and len(pp)==2 and 1<=v<=4:op,k="mul",1<<v
        elif m=="imul" and len(pp)==3 and pp[1]==reg and 2<=v<=16:op,k="mul",v
        elif m in ("add","sub") and len(pp)==2 and 1<=v<=2048:op,k="add",v if m=="add" else -v
        else:return None
        value=value*k if op=="mul" else value+k
        if not 0<=value<=MAX_VALUE:return None
        steps.append((op,k));j+=1
    return None

def pairs(insns):
    # Very cheap filter during the existing analyzer sweep, no repeated decode.
    if not any(m in ("shl","sal","imul","add","sub") for _,_,m,_ in insns):return
    targets={v for _,_,m,o in insns if (v:=branch_target(m,o)) is not None}
    for i,(_,_,mn,_) in enumerate(insns):
        if mn!="mov":continue
        first=chain_at(insns,i)
        if not first:continue
        j=first.end+1
        while j<len(insns) and j-first.end<=3 and insns[j][2]=="nop":j+=1
        if j>=len(insns):continue
        second=chain_at(insns,j)
        if not second or not (first.ops or second.ops):continue
        if first.base!=second.base or second.disp!=first.disp+4 or first.base in (first.reg,second.reg):continue
        if any(insns[k][0] in targets for k in range(i+1,second.end+1)):continue
        yield first,second,insns[second.end][0]+insns[second.end][1]

def seed_site(c):
    return {"insn_va":c.seed_va,"insn_len":c.seed_size,"imm":c.seed,"imm_va":c.seed_va+c.seed_size-4}
