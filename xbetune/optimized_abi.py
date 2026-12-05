"""Bounded, reusable optimized ABI evidence.

Signature suffixes encode original parameter positions, not conventional
fastcall. Callee register read-before-write evidence is conservative;
unresolved branches/calls/partial writes remain unknown. No blind ABI guess.
"""
import re
REGS=("eax","ecx","edx","ebx","esi","edi","ebp")
ALIAS={r:r for r in REGS}
for full,aliases in {"eax":("ax","al","ah"),"ebx":("bx","bl","bh"),"ecx":("cx","cl","ch"),"edx":("dx","dl","dh"),"esi":("si",),"edi":("di",),"ebp":("bp",)}.items():
    ALIAS.update({a:full for a in aliases})
def signature(name):
    m=re.search(r"_(\d+)__LTCG(?:_(.*))?$",name or "",re.I)
    if not m:return None
    stack=int(m[1]);tail=m[2] or "";args={}
    if stack>256 or stack%4:return None
    if tail:
        for v in tail.split("_"):
            r=re.fullmatch(r"(eax|ebx|ecx|edx|esi|edi|ebp|xmm[0-7]|st[0-7])(\d+)",v,re.I)
            if not r:return None
            reg,num=r[1].lower(),int(r[2])
            if not 1<=num<=64 or num in args or reg in args.values():return None
            args[num]=reg
    return {"stack_bytes":stack,"register_parameters":args}

def infer(res,va):
    f=res.funcs.get(va)
    if f is None:return {"status":"unknown","reason":"no discovered entry"}
    name=getattr(getattr(res,"symbols",{}).get(va),"name",None) or f.name or ""
    declared=signature(name)
    try:
        ins=res.disasm_function(va)
        if not ins or len(ins)>4096:return {"status":"unknown","reason":"function analysis bound"}
        returns={int(o,0) if o else 0 for _,_,m,o in ins if m=="ret"}
    except (ValueError,TypeError):return {"status":"unknown","reason":"invalid decoded returns"}
    if len(returns)!=1:return {"status":"unknown","reason":"ambiguous return cleanup"}
    stack=next(iter(returns))
    if declared and declared["stack_bytes"]!=stack:return {"status":"conflict","reason":"signature and return cleanup differ"}
    live=set();unresolved=False
    try:
        import capstone as cs
        from capstone import x86_const as xc
        md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
        code=res.xbe.read_va(va,f.size)
        if not code:raise ValueError()
        decoded={i.address:i for i in md.disasm(code,va)}
        work=[(va,frozenset())];seen=set();steps=0
        while work:
            addr,defs=work.pop()
            if (addr,defs) in seen:continue
            seen.add((addr,defs));steps+=1
            if steps>8192:unresolved=True;break
            i=decoded.get(addr)
            if i is None:unresolved=True;continue
            defs=set(defs);r,w=i.regs_access()
            reads={i.reg_name(x) for x in r};writes={i.reg_name(x) for x in w}
            # xor/sub same full register is a definition, not an input.
            if i.mnemonic in ("xor","sub") and len(i.operands)==2 and i.operands[0].type==i.operands[1].type==xc.X86_OP_REG and i.operands[0].reg==i.operands[1].reg and i.reg_name(i.operands[0].reg) in REGS:
                reads.discard(i.reg_name(i.operands[0].reg))
            # Saving callee-saved registers is not evidence of argument use.
            if i.mnemonic=="push" and len(i.operands)==1 and i.operands[0].type==xc.X86_OP_REG:
                v=i.reg_name(i.operands[0].reg)
                if v in ("ebx","esi","edi","ebp"):reads.discard(v)
            live.update(ALIAS[v] for v in reads if v in ALIAS and ALIAS[v] not in defs)
            defs.update(v for v in writes if v in REGS)
            if i.mnemonic=="ret":continue
            if i.group(cs.CS_GRP_CALL):
                # Unknown callee may consume live registers; evidence only.
                unresolved=True
                defs.difference_update(("eax","ecx","edx"))
            if i.group(cs.CS_GRP_JUMP):
                if len(i.operands)!=1 or i.operands[0].type!=xc.X86_OP_IMM:unresolved=True;continue
                target=i.operands[0].imm
                if target in decoded:work.append((target,frozenset(defs)))
                else:unresolved=True
                if i.mnemonic=="jmp":continue
            work.append((addr+i.size,frozenset(defs)))
    except (ImportError,AttributeError,ValueError,TypeError):unresolved=True
    if declared:
        declared_regs=set(declared["register_parameters"].values())
        status="signature_correlated" if declared_regs<=live and not (live-declared_regs) and not unresolved else "signature_lead"
    else:status="stack_candidate" if not live and not unresolved else "register_lead" if live else "unknown"
    return {"status":status,"stack_bytes":stack,"register_live_ins":sorted(live),"signature":declared,"unresolved_paths":unresolved}

def inventory(res,limit=256):
    out=[]
    for va,sy in sorted(getattr(res,"symbols",{}).items()):
        if not getattr(sy,"ltcg",False) and "LTCG" not in getattr(sy,"lib",""):continue
        if va not in res.funcs:continue
        row=infer(res,va);out.append({"name":sy.name,**row})
        if len(out)>=limit:break
    return out
