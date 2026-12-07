"""Bounded decoded native format selector leads, including unnamed helpers.

Recognize a narrow cdecl stack-argument diamond with two different Xbox
linear color-format values converging in the same register. Neither a
numeric match nor a named call proves that the value reaches the decoder.
No recipe generation, no game-specific addresses, no heuristic byte edits.
"""
from collections import defaultdict
from .disasm import split_ops,parse_imm,parse_mem,branch_target
from .fmv_texture_research import role

MAX_FUNCTIONS=65536
MAX_EDGES=131072
MAX_FUNCTION_BYTES=8192
MAX_INSNS=2048
MAX_DECODE_BYTES=4*1024*1024
MAX_LEADS=64
MAX_CALLERS=64
REGS=frozenset(("eax","ebx","ecx","edx","esi","edi"))
# Xbox linear X8R8G8B8 and R5G6B5. A literal is not a typed format.
FORMATS={0x1e:4,0x11:2}

def _mov_imm(i):
    va,n,m,o=i
    p=split_ops(o)
    if m!="mov" or len(p)!=2 or p[0] not in REGS:return None
    v=parse_imm(p[1])
    return (p[0],v) if v in FORMATS else None

def _selector(i):
    _,_,m,o=i
    p=split_ops(o)
    if m!="cmp" or len(p)!=2 or not p[0].startswith("dword ptr ["):return None
    a=parse_mem(p[0]);v=parse_imm(p[1])
    if a is None or a[:2]!=("ebp",None) or a[3] not in (8,12,16,20) or v is None or v>15:return None
    return (a[3]-8)//4,v

def _contiguous(a,b):
    return a[0]+a[1]==b[0]

def diamonds(ins):
    """Strict forward branch diamond, no flag or register propagation guess."""
    if len(ins)<8 or len(ins)>MAX_INSNS:return []
    if any(not isinstance(i,(tuple,list)) or len(i)!=4 for i in ins):return []
    if ins[0][2:]!=("push","ebp") or ins[1][2:]!=("mov","ebp, esp") or not _contiguous(ins[0],ins[1]):return []
    if not any(i[2]=="ret" for i in ins) or any(i[2]=="ret" and i[3] not in ("","0","0x0") for i in ins):return []
    indices={v[0]:i for i,v in enumerate(ins)}
    incoming=defaultdict(list)
    for va,n,m,o in ins:
        if m!="call" and (t:=branch_target(m,o)) is not None:incoming[t].append(va)
    out=[]
    for i in range(2,len(ins)-5):
        cmp,cond,a,j,b,join=ins[i:i+6]
        selector=_selector(cmp)
        if not selector or cond[2] not in ("je","jz","jne","jnz") or j[2]!="jmp":continue
        if not all(_contiguous(x,y) for x,y in zip(ins[i:i+5],ins[i+1:i+6])):continue
        if branch_target(cond[2],cond[3])!=b[0] or branch_target(j[2],j[3])!=join[0]:continue
        if incoming.get(b[0])!=[cond[0]] or incoming.get(a[0]) or incoming.get(j[0]) or incoming.get(cond[0]):continue
        left,right=_mov_imm(a),_mov_imm(b)
        if not left or not right or left[0]!=right[0] or left[1]==right[1]:continue
        arg,value=selector
        equal,other=(right,left) if cond[2] in ("je","jz") else (left,right)
        out.append({"compare_va":cmp[0],"argument_index":arg,"tested_selector":value,
            "equal_literal":equal[1],"other_literal":other[1],"join_va":join[0],
            "result_register":left[0],"branch_vas":[cond[0],a[0],j[0],b[0]],
            "literal_format_pair_observed":True})
    return out

def caller_argument(ins,call,target,arg,*,external_joins=()):
    """Only exact adjacent literal pushes and explicit cdecl cleanup.

    A register push is recognized only from an adjacent exact immediate
    definition or self-XOR preceding the complete push sequence.
    This is local call shape evidence, not complete ABI or caller coverage.
    """
    positions={v[0]:i for i,v in enumerate(ins)}
    i=positions.get(call,-1)
    if not 4<=i<len(ins)-1 or not 0<=arg<4:return None
    p=ins[i-4:i+2]
    if not all(_contiguous(a,b) for a,b in zip(p,p[1:])):return None
    if p[4][1:3]!=(5,"call") or branch_target("call",p[4][3])!=target:return None
    if p[5][2]!="add" or split_ops(p[5][3]) not in (["esp","0x10"],["esp","16"]):return None
    if any(v[2]!="push" or len(split_ops(v[3]))!=1 for v in p[:4]):return None
    selected=p[3-arg];value=parse_imm(selected[3])
    joins={t for _,_,m,o in ins if m!="call" and (t:=branch_target(m,o)) is not None}
    if any(v[0] in joins or v[0] in external_joins for v in p[1:5]):return None
    definition=None
    if value is None and selected[3] in REGS and i>=5:
        prior=ins[i-5]
        if not _contiguous(prior,p[0]) or p[0][0] in joins or p[0][0] in external_joins:return None
        operands=split_ops(prior[3])
        if len(operands)!=2 or operands[0]!=selected[3]:return None
        if prior[2]=="xor" and operands[0]==operands[1]:value=0
        elif prior[2]=="mov":value=parse_imm(operands[1])
        else:return None
        definition=prior[0]
    if value is None or value>15:return None
    return {"call_va":call,"selector_push_va":selected[0],"selector_value":value,
            "definition_va":definition,"argument_source":"immediate_push" if definition is None else "adjacent_register_definition"}


def format_consumer(ins,diamond,res):
    """Trace the selected register only through seven contiguous pushes.

    Standard named CreateTexture ABI must match the existing signature
    checker. No intervening instructions, external joins, or guessed ABI.
    This is a local value-flow lead, not end-to-end decoder compatibility.
    """
    from .texture_composite_paths import api
    positions={v[0]:i for i,v in enumerate(ins)}
    i=positions.get(diamond["join_va"],-1)
    if i<0 or i+8>len(ins):return None
    p=ins[i:i+8]
    if not all(_contiguous(a,b) for a,b in zip(p,p[1:])):return None
    if any(v[2]!="push" for v in p[:7]):return None
    if p[2][3]!=diamond["result_register"]:return None
    if p[7][1:3]!=(5,"call"):return None
    target=branch_target("call",p[7][3])
    if target is None or api(res,target)!="D3DDevice_CreateTexture":return None
    external=getattr(res,"branch_destinations",())
    joins={t for _,_,m,o in ins if m!="call" and (t:=branch_target(m,o)) is not None}
    if any(v[0] in joins or v[0] in external for v in p[1:]):return None
    return {"call_va":p[7][0],"format_push_va":p[2][0],"api":"D3DDevice_CreateTexture",
            "conditional_register_flow_observed":True,"allocation_success_verified":False}

def inspect(x,res,*,stopped=lambda:False):
    out={"schema":"xbetune-fmv-selector-leads-v1","leads":[],"truncated":False,
         "functions_examined":0,"decoded_bytes":0,"patch_eligible":False}
    funcs=getattr(res,"funcs",{})
    owner=getattr(res,"xbe",None)
    if owner is None or owner.sha256()!=x.sha256() or not isinstance(funcs,dict):
        out["status"]="analysis_identity_unavailable";return out
    callers=defaultdict(list);roots=[];edges=0
    for idx,(va,f) in enumerate(funcs.items()):
        if stopped() or idx>=MAX_FUNCTIONS:out["truncated"]=True;break
        for call,target in f.calls:
            if edges>=MAX_EDGES:out["truncated"]=True;break
            edges+=1
            if len(callers[target])<=MAX_CALLERS:callers[target].append((va,call))
        if out["truncated"]:break
        if 0<f.size<=MAX_FUNCTION_BYTES:roots.append(va)
    cache={}
    def decode(va):
        if va in cache:return cache[va]
        f=funcs.get(va)
        if not f or not 0<f.size<=MAX_FUNCTION_BYTES:return []
        if out["decoded_bytes"]+f.size>MAX_DECODE_BYTES:
            out["truncated"]=True;return []
        if stopped():out["truncated"]=True;return []
        out["decoded_bytes"]+=f.size
        ins=res.disasm_function(va)
        if len(ins)>MAX_INSNS:out["truncated"]=True;ins=[]
        cache[va]=ins
        return ins
    # Prefer callees with a recognized texture creation edge or a movie
    # caller; then scan unnamed helpers using the remaining bounded budget.
    def named_edges(f):
        return {role(getattr(funcs.get(t),"name",None)) for _,t in f.calls}
    preferred=[];remaining=[]
    for va in roots:
        (preferred if "texture_create" in named_edges(funcs[va]) else remaining).append(va)
    for va in preferred+remaining:
        if stopped() or out["decoded_bytes"]>=MAX_DECODE_BYTES:out["truncated"]=True;break
        # Cheap exact prologue prefilter avoids decoding unrelated functions.
        raw=x.read_va(va,3)
        if raw not in (b"\x55\x8b\xec",b"\x55\x89\xe5"):continue
        ins=decode(va);out["functions_examined"]+=1
        for d in diamonds(ins):
            local=callers[va]
            known=[];unknown=0
            for parent,call in local[:MAX_CALLERS]:
                row=caller_argument(decode(parent),call,va,d["argument_index"],external_joins=getattr(res,"branch_destinations",()))
                if row:known.append(row)
                else:unknown+=1
            # External joins and references remain unresolved, even if
            # all indexed direct callers have a literal selector.
            branch_set=getattr(res,"branch_destinations",set())
            external=any(p in branch_set for p in d["branch_vas"])
            related=named_edges(funcs[va])
            for parent,_ in local[:MAX_CALLERS]:related.update(named_edges(funcs[parent]))
            consumer=format_consumer(ins,d,res)
            out["leads"].append({**d,"function_va":va,"indexed_direct_callers":len(local),
                "local_format_consumer":consumer,
                "literal_callers":known,"unresolved_indexed_callers":unknown,
                "caller_count_capped":len(local)>MAX_CALLERS,
                "branch_destination_references_present":external,
                "named_context":sorted(v for v in related if v),
                "movie_context_lead":"decoder_copy" in related,
                "texture_context_lead":"texture_create" in related,
                "format_dataflow_verified":False,"decoder_conversion_verified":False,
                "pitch_flow_verified":False,"all_callers_verified":False,"patch_eligible":False})
            if len(out["leads"])>=MAX_LEADS:out["truncated"]=True;break
        if len(out["leads"])>=MAX_LEADS:break
    out["status"]="selector_leads" if out["leads"] else "no_supported_selector_shape"
    out["note"]="Narrow decoded literal diamonds; alternate selector domains, table switches, LTCG and indirect callers remain unresolved."
    return out
