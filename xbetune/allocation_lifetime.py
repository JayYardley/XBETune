"""Read-only, bounded allocation/release provenance.

Only exact absolute indirect kernel calls and straight-line register copies
can form a pair. A pair is a static candidate, not proof that either call
runs, that a pointer is non-null, or that a heap can be resized.
Kernel API identities: https://xboxdevwiki.net/Kernel
"""
from dataclasses import dataclass
from .disasm import split_ops, REG32
import struct

LIMIT=4096
MAX_WINDOW=24
MAX_INSNS=200000
ALLOC={14:17,15:17,165:171,166:171}
FREE={17:"pool",171:"contiguous",199:"virtual"}
COUNT_KEYS=("pool_release_sites","contiguous_release_sites","virtual_release_sites","pool_pointer_pairs","contiguous_pointer_pairs")
REGS=REG32-{"esp","ebp"}

@dataclass(frozen=True)
class Pair:
    allocation:int
    release:int
    ordinal:int

def exact_call(xbe,insn,ordinal):
    va,n,m,_=insn
    if n!=6 or m!="call":return False
    raw=xbe.read_va(va,n)
    return bool(raw and len(raw)==6 and raw[:2]==b"\xff\x15" and xbe.kernel_imports.get(struct.unpack_from("<I",raw,2)[0])==ordinal)

def _function_pairs(xbe,insns,calls,branches):
    # Every branch target resets provenance; no speculative cross-block paths.
    for i,insn in enumerate(insns):
        va,n,_,_=insn;ordinal=calls.get(va)
        if ordinal not in ALLOC or not exact_call(xbe,insn,ordinal):continue
        if any(va+j in branches for j in range(1,n)):continue
        regs={"eax"};end=va+n
        for j in range(i+1,min(len(insns),i+1+MAX_WINDOW)):
            addr,size,m,op=insns[j]
            if addr!=end or any(addr+k in branches for k in range(size)):break
            end=addr+size
            args=split_ops(op)
            if m=="nop":continue
            if m=="mov" and len(args)==2 and args[0] in REGS and args[1] in REGS:
                if args[1] in regs:regs.add(args[0])
                else:regs.discard(args[0])
                if not regs:break
                continue
            if m=="push" and op in regs and j+1<len(insns):
                nxt=insns[j+1];release=nxt[0];free=ALLOC[ordinal]
                if release==end and not any(release+k in branches for k in range(nxt[1])) and calls.get(release)==free and exact_call(xbe,nxt,free):
                    yield Pair(va,release,ordinal)
            # Calls, branches, memory accesses, stack changes and unsupported
            # arithmetic end this deliberately narrow provenance chain.
            break

def inventory(xbe,res):
    sites=set();pairs=set();truncated=False;budget=MAX_INSNS
    branches=getattr(res,"branch_destinations",set())
    for fn,f in getattr(res,"funcs",{}).items():
        calls={va:o for va,o,_ in getattr(f,"kernel_calls",()) if o in ALLOC or o in FREE}
        if not calls:continue
        for va,o in calls.items():
            if o not in FREE or (va,o) in sites:continue
            if len(sites)>=LIMIT:truncated=True;continue
            sites.add((va,o))
        if not any(o in ALLOC for o in calls.values()) or not any(o in (17,171) for o in calls.values()):continue
        size=getattr(f,"size",0)
        if not 0<size<=budget or not hasattr(res,"disasm_function"):
            truncated=True;continue
        # Size in bytes is a conservative upper bound on instruction count.
        budget-=size
        insns=res.disasm_function(fn)
        for pair in _function_pairs(xbe,insns,calls,branches):
            if pair in pairs:continue
            if len(pairs)>=LIMIT:truncated=True;break
            pairs.add(pair)
    return sites,pairs,truncated

def summary(xbe,res):
    sites,pairs,truncated=inventory(xbe,res)
    counts={k:0 for k in COUNT_KEYS}
    for _,o in sites:counts[FREE[o]+"_release_sites"]+=1
    for p in pairs:counts[FREE[ALLOC[p.ordinal]]+"_pointer_pairs"]+=1
    return {"counts":counts,"truncated":truncated}
