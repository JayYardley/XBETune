"""Narrow decoded null/non-null path observations, not a recovery proof.

Recognize exact short paths to a return, optional explicit scalar EAX
result, and matching-family release calls with direct absolute slot
arguments. Do not assume the called function succeeds or a slot is live.
No control-flow joins, loops, unknown calls or arbitrary stack effects
are followed. Never emit executable edits.
"""
import struct
from .allocation_lifetime import exact_call
from .heap_inventory import _writable
from .disasm import branch_target
MAX_STEPS=24
MAX_JUMP=128
KINDS=("null_constant_return","null_unspecified_return","null_cleanup_return","null_unresolved",
       "nonnull_return","nonnull_unresolved")
def walk(x,ins,start,branches):
    index={r[0]:i for i,r in enumerate(ins)}
    va=start;seen=set();eax=None;cleanup=0
    for _ in range(MAX_STEPS):
        if va in seen or va not in index:return None,cleanup
        seen.add(va);i=index[va];a,n,m,o=ins[i];raw=x.read_va(a,n)
        if not raw or any(a+k in branches for k in range(1,n)):return None,cleanup
        nxt=a+n
        if raw in (b"\xc3",) or len(raw)==3 and raw[0]==0xc2:
            return ("constant" if eax is not None else "unspecified"),cleanup
        if raw==b"\x90":pass
        elif raw in (b"\x31\xc0",b"\x33\xc0"):eax=0
        elif len(raw)==5 and raw[0]==0xb8:eax=struct.unpack_from("<I",raw,1)[0]
        elif raw in (b"\xc9",b"\x5d",b"\x5b",b"\x5e",b"\x5f",b"\x89\xec",b"\x8b\xe5"):pass
        elif len(raw)==6 and raw[:2]==b"\xff\x35" and i+1<len(ins):
            slot=struct.unpack_from("<I",raw,2)[0];call=ins[i+1]
            if not _writable(x,slot) or call[0]!=nxt or any(call[0]+k in branches for k in range(call[1])) or not any(exact_call(x,call,o) for o in (17,171)):return None,cleanup
            cleanup+=1;eax=None;nxt=call[0]+call[1]
        elif m=="jmp" and (len(raw)==2 and raw[0]==0xeb or len(raw)==5 and raw[0]==0xe9):
            delta=struct.unpack_from("<b" if len(raw)==2 else "<i",raw,1)[0]
            target=nxt+delta
            if target!=branch_target(m,o) or not nxt<=target<=nxt+MAX_JUMP:return None,cleanup
            nxt=target
        else:return None,cleanup
        va=nxt
    return None,cleanup

def inspect(x,ins,compare,branches):
    from .allocation_consumers import null_branch
    if not null_branch(x,ins,compare,branches):return None
    branch=ins[compare+1]
    fall=branch[0]+branch[1];target=branch_target(branch[2],branch[3])
    null,nonnull=(target,fall) if branch[2] in ("je","jz") else (fall,target)
    a,cleanup=walk(x,ins,null,branches);b,_=walk(x,ins,nonnull,branches)
    kind="null_unresolved" if a is None else "null_cleanup_return" if cleanup else "null_constant_return" if a=="constant" else "null_unspecified_return"
    return kind,"nonnull_return" if b is not None else "nonnull_unresolved"

def clean(v,branches):
    if not isinstance(v,dict) or any(type(v.get(k))!=int or not 0<=v[k]<=branches for k in KINDS):return None
    if sum(v[k] for k in KINDS[:4])!=branches or sum(v[k] for k in KINDS[4:])!=branches:return None
    return {k:v[k] for k in KINDS}
