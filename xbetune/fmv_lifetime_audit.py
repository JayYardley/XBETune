"""Bounded audit of literal resource-slot references, not an alias proof.

Scan mapped section bytes once for selected 32-bit slot addresses. Decode
only containing discovered functions, and classify exact local operands.
A literal match in data or unrecognized code remains unresolved; computed
addresses, indirect stores, asynchronous consumers and reference counts
are not established by this audit.
"""
from collections import defaultdict,Counter
from bisect import bisect_right
import re
import struct
from .disasm import split_ops,parse_mem,parse_imm,branch_target
from .surface_provenance import slot
from .texture_composite_paths import api
from .fmv_copy_flow import _raw_call

MAX_SLOTS=128
MAX_SCAN_BYTES=32*1024*1024
MAX_DECODE_BYTES=2*1024*1024
MAX_FUNCTION_BYTES=8192
MAX_INSNS=2048
MAX_MATCHES=4096
MAX_ROWS_PER_SLOT=128
MAX_SECTIONS=512

def _at(ins,i):
    if not 0<=i<len(ins):return None
    return ins[i]

def _next(ins,i):
    a,b=_at(ins,i),_at(ins,i+1)
    return b if a and b and a[0]+a[1]==b[0] else None

def _direct(x,res,i,expected,params):
    if not i or i[1:3]!=(5,"call"):return False
    target=branch_target("call",i[3])
    sym=getattr(res,"symbols",{}).get(target)
    sig=getattr(sym,"sig",None) or {}
    return bool(sym and not getattr(sym,"ltcg",True) and sym.base==expected
        and sig.get("conv")=="stdcall"
        and tuple(v["name"] for v in sig.get("params",()))==params
        and _raw_call(x,i[0],target))

def classify(x,res,ins,i,address,expected,joins=()):
    """Classify the exact decoded operand; never infer pointer lifetime."""
    va,n,m,o=ins[i];p=split_ops(o)
    if m=="push" and len(p)==1:
        next_i=_next(ins,i)
        if parse_imm(p[0])==address:
            return "creation_output_address" if va in expected["create"] else "address_escape"
        if slot(x,p[0])!=address:return "unresolved_literal"
        if va in expected["view"]:return "surface_accessor_read"
        if va in expected["lock"]:return "surface_lock_read"
        if next_i and next_i[0] not in joins:
            if _direct(x,res,next_i,"D3DResource_Release",("pThis",)):
                return "release_call_lead"
            if _direct(x,res,next_i,"D3DSurface_UnlockRect",("pThis",)):
                return "unlock_call_lead"
            after=_next(ins,i+1)
            if next_i[2]=="push" and parse_imm(next_i[3]) in (0,1,2,3) and after and after[0] not in joins:
                if _direct(x,res,after,"D3DDevice_SetTexture",("Stage","pTexture")):
                    return "texture_binding_lead"
        return "unclassified_pointer_argument"
    if m=="mov" and len(p)==2:
        if slot(x,p[0],write=True)==address:
            if va in expected["store"] and p[1]=="eax":return "surface_accessor_store"
            return "slot_clear" if parse_imm(p[1])==0 else "other_slot_write"
        if slot(x,p[1])==address:return "pointer_read_or_alias"
        if parse_imm(p[1])==address:return "address_escape"
    if m=="lea" and len(p)==2:
        mem=parse_mem(p[1])
        if mem and mem[:2]==(None,None) and mem[3]==address:return "address_escape"
    return "unresolved_literal"

def inspect(x,res,links,*,stopped=lambda:False):
    out={"schema":"xbetune-fmv-lifetime-audit-v1","slots":[],"truncated":False,
        "scan_bytes":0,"decoded_bytes":0,"literal_matches":0,"patch_eligible":False,
        "alias_closure_verified":False,"runtime_lifetime_verified":False}
    owner=getattr(res,"xbe",None)
    if owner is None or owner.sha256()!=x.sha256():
        out["status"]="analysis_identity_unavailable";return out
    selected={}
    for l in links.get("links",[])[:64]:
        for key in ("texture_slot_va","surface_slot_va"):
            a=l[key]
            if type(a)!=int or not 0<=a<=0xffffffff or slot(x,f"dword ptr [{a:#x}]")!=a:continue
            selected.setdefault(a,{"roles":set(),"create":set(),"view":set(),"store":set(),"lock":set()})["roles"].add(key)
    if not selected:
        out["status"]="no_linked_slots";return out
    if len(selected)>MAX_SLOTS:
        out["truncated"]=True;return out
    # Recover known instruction starts from the same local link inventory.
    # Do not mark any arbitrary same-slot read/write as expected.
    cache={}
    def decoded(fn):
        if fn in cache:return cache[fn]
        f=getattr(res,"funcs",{}).get(fn)
        if not f or not 0<f.size<=MAX_FUNCTION_BYTES:return None
        if stopped() or out["decoded_bytes"]+f.size>MAX_DECODE_BYTES:
            out["truncated"]=True;return None
        out["decoded_bytes"]+=f.size
        ins=res.disasm_function(fn)
        if len(ins)>MAX_INSNS:out["truncated"]=True;return None
        starts=[i[0] for i in ins]
        if starts!=sorted(set(starts)):return None
        joins={t for _,_,m,o in ins if m!="call" and (t:=branch_target(m,o)) is not None}
        cache[fn]=(ins,starts,joins)
        return cache[fn]
    def before(fn,call,count):
        got=decoded(fn)
        if not got:return None
        ins,starts,_=got
        j=bisect_right(starts,call)-1
        if j<count or starts[j]!=call:return None
        return ins[j-count][0]
    for l in links.get("links",[])[:64]:
        tex,surf=l["texture_slot_va"],l["surface_slot_va"]
        if tex not in selected or surf not in selected:continue
        pairs=((tex,"create",before(l["selector_function_va"],l["creation_call_va"],7)),
            (tex,"view",before(l["function_va"],l["accessor_call_va"],1)),
            (surf,"store",l["surface_store_va"]))
        for a,kind,va in pairs:
            if va is not None:selected[a][kind].add(va)
        # The link points to a copy call, but the locked operand belongs
        # to the actual lock call. Recover it from the exact copy sequence.
        lock=l.get("lock_call_va")
        if lock is not None:
            got=decoded(l["copy_function_va"])
            if got:
                ins,starts,_=got
                j=bisect_right(starts,lock)-1
                if j>=1 and ins[j][2]=="call" and ins[j-1][2]=="push":
                    selected[surf]["lock"].add(ins[j-1][0])
    words={struct.pack("<I",a):a for a in selected}
    pattern=re.compile(b"|".join(re.escape(k) for k in words))
    rows=defaultdict(list);counts=defaultdict(Counter)
    seen=set()
    sections=getattr(x,"sections",())
    for si,sec in enumerate(sections):
        if stopped() or si>=MAX_SECTIONS:out["truncated"]=True;break
        size=min(sec.vsize,sec.raw_size)
        if size<=0:continue
        if out["scan_bytes"]+size>MAX_SCAN_BYTES:out["truncated"]=True;break
        raw=x.read_va(sec.vaddr,size)
        if raw is None or len(raw)!=size:out["truncated"]=True;break
        out["scan_bytes"]+=size
        # Advance by one to preserve overlapping raw literal occurrences.
        start=0
        while (m:=pattern.search(raw,start)) is not None:
            start=m.start()+1
            if stopped() or out["literal_matches"]>=MAX_MATCHES:
                out["truncated"]=True;break
            out["literal_matches"]+=1
            a=words[m.group()];ref=sec.vaddr+m.start()
            kind="data_literal" if not sec.executable else "unresolved_literal"
            instruction=None
            if sec.executable:
                f=res.func_at(ref)
                got=decoded(f.va) if f else None
                if got:
                    ins,starts,joins=got
                    i=bisect_right(starts,ref)-1
                    if i>=0 and starts[i]<=ref and ref+4<=starts[i]+ins[i][1]:
                        instruction=starts[i]
                        # A recognized operand must contain this whole literal.
                        all_joins=joins|{v for v in starts[max(0,i-1):i+3]
                            if v in getattr(res,"branch_destinations",())}
                        kind=classify(x,res,ins,i,a,selected[a],all_joins)
            key=(a,ref)
            if key in seen:continue
            seen.add(key)
            counts[a][kind]+=1
            if len(rows[a])<MAX_ROWS_PER_SLOT:
                rows[a].append({"literal_va":ref,"instruction_va":instruction,"kind":kind})
            else:out["truncated"]=True
        if out["truncated"]:break
    for a,roles in sorted(selected.items()):
        c=counts[a]
        risks=sum(c[k] for k in ("address_escape","other_slot_write","pointer_read_or_alias",
            "unclassified_pointer_argument","unresolved_literal","data_literal"))
        out["slots"].append({"slot_va":a,"roles":sorted(roles["roles"]),
            "counts":dict(c),"reference_leads":rows[a],"unresolved_reference_leads":risks,
            "release_call_leads":c["release_call_lead"],"unlock_call_leads":c["unlock_call_lead"],
            "reference_count_zero_verified":False,"all_accesses_verified":False})
    out["status"]="partial_literal_audit" if out["truncated"] else "literal_audit"
    out["note"]="Literal coverage only. A release call is not proof of final release; computed aliases and runtime order are unknown."
    return out
