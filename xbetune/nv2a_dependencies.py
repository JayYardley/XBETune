"""Bounded recognition of inline GPU-command-like immediate stores.

Only contiguous decoded dword stores through one non-stack register, with
two or more complete plausible packets and different recognized methods.
This is positive heuristic evidence, not proof of DMA submission or object
class, runtime execution, shader semantics, or a safe patch location.
"""
from collections import Counter
from .disasm import split_ops,parse_mem,parse_imm,branch_target

MAX_INSNS=2000000
MAX_RUNS=1024
MAX_WORDS=64
KEYS=("stencil_enable","stencil_clear","stencil_write","destination_alpha","surface_format",
      "surface_pitch","surface_offsets","runtime_aa","depth_test","alpha_write")
# Method IDs and encodings independently checked against public emulator definitions.
METHODS={0x208,0x20c,0x210,0x214,0x30c,0x32c,0x344,0x348,0x358,0x370,0x374,0x378,0x1d7c,0x1d94}
BLENDS={0,1,*range(0x300,0x309),*range(0x8001,0x8005)}
STENCIL_OPS={0,0x1e00,0x1e01,0x1e02,0x1e03,0x150a,0x8507,0x8508}

def classify(method,value):
    """None means unrecognized/implausible; empty tuple is a valid neutral setting."""
    if method in (0x30c,0x32c):
        if value not in (0,1):return None
        return (("depth_test" if method==0x30c else "stencil_enable"),) if value else ()
    if method in (0x344,0x348):
        if value not in BLENDS:return None
        return ("destination_alpha",) if value in (0x304,0x305,0x308) else ()
    if method in (0x370,0x374,0x378):
        if value not in STENCIL_OPS:return None
        return ("stencil_write",) if value!=0x1e00 else ()
    if method==0x358:
        if value&~0x01010101:return None
        return ("alpha_write",) if value&0x01000000 else ()
    if method==0x208:
        if not (1<=value&15<=10 and (value>>4)&15 in (1,2) and (value>>8)&15 in (1,2) and (value>>12)&15 in (0,1,2)):return None
        return ("surface_format",)
    if method==0x20c:
        if not value&0xffff:return None
        return ("surface_pitch",)
    if method in (0x210,0x214):
        if value>=256*1048576:return None
        return ("surface_offsets",)
    if method==0x1d7c:
        # Other bits vary; do not interpret undocumented encodings.
        return ("runtime_aa",) if value in (0,1) else None
    if method==0x1d94:
        if not value or value&~0xf3:return None
        return ("stencil_clear",) if value&2 else ()
    return None

def packet(words,i):
    header=words[i]
    if header&0xe0030003 not in (0,0x40000000):return None
    method=header&0x1ffc;count=(header>>18)&0x7ff
    if not 1<=count<=8 or i+1+count>len(words):return None
    hits=[];methods=set()
    for j in range(count):
        m=method if header&0x40000000 else method+4*j
        if m not in METHODS:return None
        kinds=classify(m,words[i+1+j])
        if kinds is None:return None
        hits.extend(kinds);methods.add(m)
    return i+1+count,methods,hits

def sequences(insns):
    # Never infer a command stream from raw constants or stack arguments.
    joins={t for _,_,m,o in insns if m!="call" and (t:=branch_target(m,o)) is not None}
    run=[];previous=None
    def emit(rows):
        words=[r[4] for r in rows];i=0
        while i<len(words):
            start=i;methods=set();hits=[];packets=0
            while i<len(words):
                p=packet(words,i)
                if p is None:break
                i,ms,ks=p;methods.update(ms);hits.extend(ks);packets+=1
            if packets>=2 and len(methods)>=2 and hits:
                yield (rows[start][0],rows[i-1][0]+rows[i-1][1],Counter(hits))
            if i==start:i+=1
    for va,n,m,o in insns:
        p=split_ops(o) if m=="mov" else []
        mem=parse_mem(p[0]) if len(p)==2 and p[0].startswith("dword ptr [") and ":" not in p[0] else None
        v=parse_imm(p[1]) if len(p)==2 else None
        valid=mem is not None and mem[0] in ("eax","ebx","ecx","edx","esi","edi") and mem[1] is None and v is not None
        if run and (not valid or va!=previous or va in joins or mem[0]!=run[-1][2] or mem[3]!=run[-1][3]+4 or len(run)>=MAX_WORDS):
            yield from emit(run);run=[]
        if valid:run.append((va,n,mem[0],mem[3],v))
        previous=va+n
    if run:yield from emit(run)

class Inventory:
    def __init__(self):
        self.runs=[];self.examined=0;self.truncated=False
    def instructions(self,insns):
        remaining=MAX_INSNS-self.examined
        if len(insns)>remaining:self.truncated=True
        if remaining<=0 or len(self.runs)>=MAX_RUNS:
            if insns:self.truncated=True
            return
        self.examined+=min(len(insns),remaining)
        for run in sequences(insns[:remaining]):
            if len(self.runs)>=MAX_RUNS:self.truncated=True;break
            self.runs.append(run)
    def finish(self,targets):
        # Reject externally reachable entry points in the middle of a packet run.
        from bisect import bisect_right
        targets=sorted(targets)
        self.runs=[r for r in self.runs if (i:=bisect_right(targets,r[0]))==len(targets) or targets[i]>=r[1]]
    def summary(self):
        c=Counter({k:0 for k in KEYS})
        for _,_,hits in self.runs:c.update(hits)
        return {"counts":dict(c),"candidate_runs":len(self.runs),"instructions_examined":self.examined,"truncated":self.truncated}

def summary(res):
    inv=getattr(res,"nv2a_inventory",None)
    return inv.summary() if isinstance(inv,Inventory) else Inventory().summary()

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool:return None
    n=v.get("candidate_runs");examined=v.get("instructions_examined");c=v.get("counts")
    if type(n)!=int or not 0<=n<=MAX_RUNS or type(examined)!=int or not 0<=examined<=MAX_INSNS:return None
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=n*MAX_WORDS for k in KEYS):return None
    if n*4>examined or not n<=sum(c[k] for k in KEYS)<=min(n*MAX_WORDS,examined):return None
    return {"counts":{k:c[k] for k in KEYS},"candidate_runs":n,"instructions_examined":examined,"truncated":v["truncated"]}

def compatibility(before,after,observations):
    c=observations["counts"];changed={k for k in before.keys()&after.keys() if before[k]!=after[k]}
    out=[]
    if changed&{"AutoDepthStencilFormat","EnableAutoDepthStencil"} and any(c[k] for k in ("stencil_enable","stencil_clear","stencil_write","depth_test")):
        out.append(("inline_depth_state","Inline GPU-command-like depth/stencil settings detected; investigate active rendering paths before changing depth semantics."))
    if "BackBufferFormat" in changed and (c["destination_alpha"] or c["alpha_write"]):
        out.append(("inline_alpha_state","Inline GPU-command-like destination-alpha or alpha-write settings detected; preserve framebuffer alpha until dependencies are resolved."))
    if "MultiSampleType" in changed and (c["runtime_aa"] or c["surface_format"]):
        out.append(("inline_aa_state","Inline GPU-command-like antialiasing/surface configuration detected; changing initial AA may not update later commands."))
    if changed&{"width","height","BackBufferFormat","AutoDepthStencilFormat","MultiSampleType"} and any(c[k] for k in ("surface_format","surface_pitch","surface_offsets")):
        out.append(("inline_surface_layout","Inline GPU-command-like surface layout detected; investigate pitch, offset and format relationships."))
    return out
