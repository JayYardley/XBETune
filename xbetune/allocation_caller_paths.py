"""Bounded direct-caller observation of a conditional callee return value.

An explicit null-path EAX value is a hypothetical return, not proof of ABI,
execution, error semantics or correct stack restoration. A caller may
check, propagate, overwrite or escape it. Only exact direct CALLs and
narrow local instructions are followed; no executable edits are emitted.
"""
import struct
from collections import deque
from .heap_inventory import reg_copy
from .allocation_lifetime import exact_call
from .disasm import split_ops,parse_imm,branch_target

MAX_EDGES=256
MAX_ROOTS=64
MAX_BYTES=250000
MAX_DEPTH=2
WINDOW=12
REGS=("eax","ecx","edx","ebx","esp","ebp","esi","edi")
KINDS=("checked_branch","checked_no_branch","propagated","overwritten","allocation_without_check","escaped","unresolved")

def observe(x,ins,i,value,branches):
    """Return category, optional equality-branch direction for this value."""
    from .allocation_consumers import null_branch
    live={0};end=ins[i][0]+ins[i][1]
    for j in range(i+1,min(len(ins),i+1+WINDOW)):
        va,n,m,ops=ins[j]
        if va!=end or any(va+k in branches for k in range(n)):break
        end=va+n;raw=x.read_va(va,n)
        if not raw:break
        if raw==b"\x90":continue
        if raw==b"\xc3" or len(raw)==3 and raw[0]==0xc2:
            return ("propagated" if 0 in live else "unresolved"),None
        if raw in (b"\xc9",b"\x89\xec",b"\x8b\xe5") or raw in (b"\x5b",b"\x5d",b"\x5e",b"\x5f"):
            if len(raw)==1 and 0x58<=raw[0]<=0x5f:live.discard(raw[0]-0x58)
            continue
        cp=reg_copy(raw) if m=="mov" else None
        if cp:
            dst,src=cp
            if src in live:live.add(dst)
            else:live.discard(dst)
            if not live:return "overwritten",None
            continue
        if len(raw)==5 and 0xb8<=raw[0]<=0xbf:
            live.discard(raw[0]-0xb8)
            if not live:return "overwritten",None
            continue
        if len(raw)==2 and raw[0] in (0x31,0x33) and raw[1]&0xc0==0xc0 and (raw[1]>>3)&7==raw[1]&7:
            live.discard(raw[1]&7)
            if not live:return "overwritten",None
            continue
        p=split_ops(ops);names={REGS[r] for r in live}
        if len(p)==2 and p[0] in names:
            cmp=parse_imm(p[1]) if m=="cmp" else 0 if m=="test" and p[0]==p[1] else None
            if cmp is not None:
                if null_branch(x,ins,j,branches):
                    eq=value==cmp
                    return "checked_branch",eq if ins[j+1][2] in ("je","jz") else not eq
                return "checked_no_branch",None
        if m=="push":
            if len(raw)==1 and raw[0]-0x50 in live:return "escaped",None
            if len(raw)==5 and raw[0]==0x68 or len(raw)==2 and raw[0]==0x6a:
                if j+1<len(ins):
                    call=ins[j+1]
                    if call[0]==end and not any(end+k in branches for k in range(call[1])) and exact_call(x,call,165):return "allocation_without_check",None
                break
        if m=="mov" and len(p)==2 and "[" in p[0] and p[1] in names:return "escaped",None
        break
    return "unresolved",None

def scan(x,res,roots):
    """Follow direct callers for at most two levels and bounded decode work."""
    roots=sorted(set(roots));limited=len(roots)>MAX_ROOTS
    queue=deque((fn,value,1) for fn,value in roots[:MAX_ROOTS])
    seen=set();edges={};decoded={};remaining=MAX_BYTES;branches=getattr(res,"branch_destinations",set())
    funcs=getattr(res,"funcs",{});callers=getattr(res,"callers",{})
    while queue:
        target,value,depth=queue.popleft()
        if (target,value) in seen:continue
        seen.add((target,value))
        if target not in funcs:continue
        for fn in sorted(callers.get(target,())):
            if fn not in funcs:limited=True;continue
            f=funcs[fn]
            if fn not in decoded:
                if not 0<f.size<=remaining:
                    limited=True;decoded[fn]=([], {})
                else:
                    remaining-=f.size
                    ins=res.disasm_function(fn);decoded[fn]=(ins,{row[0]:i for i,row in enumerate(ins)})
            ins,index=decoded[fn]
            for va,dest in getattr(f,"calls",()):
                if dest!=target:continue
                key=(target,value,va)
                if key in edges:continue
                if len(edges)>=MAX_EDGES:return edges,True
                kind,direction="unresolved",None
                i=index.get(va)
                if i is not None:
                    a,n,m,_=ins[i];raw=x.read_va(a,n)
                    if n==5 and m=="call" and raw and raw[0]==0xe8 and a+5+struct.unpack_from("<i",raw,1)[0]==target and not any(a+k in branches for k in range(1,n)):
                        kind,direction=observe(x,ins,i,value,branches)
                edges[key]=(kind,direction,depth)
                if kind=="propagated" and fn!=target:
                    if depth<MAX_DEPTH:queue.append((fn,value,depth+1))
                    elif callers.get(fn):limited=True
    return edges,limited

def summary(x,res,roots):
    edges,limited=scan(x,res,roots)
    counts=dict.fromkeys(KINDS,0);taken=fallthrough=second=0
    for kind,direction,depth in edges.values():
        counts[kind]+=1
        taken+=int(direction is True);fallthrough+=int(direction is False);second+=int(depth==2)
    return {"edges":len(edges),"counts":counts,"branch_taken":taken,"branch_fallthrough":fallthrough,"second_level_edges":second,"truncated":limited}

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool:return None
    c=v.get("counts");n=v.get("edges")
    if type(n)!=int or not 0<=n<=MAX_EDGES or not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=n for k in KINDS) or sum(c[k] for k in KINDS)!=n:return None
    keys=("branch_taken","branch_fallthrough","second_level_edges")
    if any(type(v.get(k))!=int or not 0<=v[k]<=n for k in keys) or v["branch_taken"]+v["branch_fallthrough"]!=c["checked_branch"]:return None
    return {"edges":n,"counts":{k:c[k] for k in KINDS},**{k:v[k] for k in keys},"truncated":v["truncated"]}
