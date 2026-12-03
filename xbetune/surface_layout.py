"""Experimental linear surface descriptors; no tiled-layout or allocator ABI claims."""
from dataclasses import dataclass
from .disasm import split_ops,parse_mem,parse_imm,branch_target
from .computed_dimensions import chain_at,seed_site

MAX_LEADS=256
ALIGNMENTS=(1,16,32,64,128,256,512,1024,2048,4096)

def align(n,a):return (n+a-1)//a*a

@dataclass(frozen=True)
class Store:
    index:int
    end:int
    base:str
    disp:int
    value:int
    site:dict
    chain:object=None

    def replacement(self,value):
        return self.chain.replacement(value) if self.chain else value

def store_at(insns,i):
    a,n,m,o=insns[i];pp=split_ops(o)
    if m=="mov" and len(pp)==2 and "dword" in pp[0] and "[" in pp[0] and n>=6:
        mem=parse_mem(pp[0]);v=parse_imm(pp[1])
        if mem and mem[1] is None and v is not None:
            return Store(i,i,mem[0] or "abs",mem[3],v,{"insn_va":a,"insn_len":n,"imm":v,"imm_va":a+n-4})
    c=chain_at(insns,i)
    if c:return Store(i,c.end,c.base,c.disp,c.value,seed_site(c),c)
    return None

def layouts(insns):
    """Four consecutive dword stores at offsets 0,4,8,12: W,H,pitch,bytes.
    Refuse branches, inconsistent bases, and ambiguous byte-per-pixel matches.
    """
    if len(insns)<4:return
    targets={v for _,_,m,o in insns if (v:=branch_target(m,o)) is not None}
    for i,(_,_,m,_) in enumerate(insns):
        if m!="mov":continue
        first=store_at(insns,i)
        if not first or not 320<=first.value<=1920:continue
        stores=[first]
        for k in range(1,4):
            j=stores[-1].end+1
            while j<len(insns) and j-stores[-1].end<=3 and insns[j][2]=="nop":j+=1
            if j>=len(insns):break
            s=store_at(insns,j)
            if not s or s.base!=first.base or s.disp!=first.disp+4*k:break
            stores.append(s)
        if len(stores)!=4:continue
        w,h,pitch,size=(s.value for s in stores)
        if not 240<=h<=1080 or pitch<=0 or size!=pitch*h:continue
        # Require one unambiguous pixel width; alignment itself can be ambiguous.
        matches={b:tuple(a for a in ALIGNMENTS if align(w*b,a)==pitch) for b in (2,4)}
        matches={b:a for b,a in matches.items() if a}
        if len(matches)!=1:continue
        if any(insns[k][0] in targets for k in range(i+1,stores[-1].end+1)):continue
        bpp,alignments=next(iter(matches.items()))
        last=insns[stores[-1].end]
        yield tuple(stores),bpp,alignments,last[0]+last[1]

def targets_for(stores,bpp,alignments,target,ram_mb):
    """Only emit a single unambiguous linear layout, with bounded size.
    This cap is a per-surface ceiling, not a measurement of free RAM.
    """
    w,h=target
    if not (0<w<=1920 and 0<h<=1080 and ram_mb in (64,128,256)):return None
    pitches={align(w*bpp,a) for a in alignments}
    if len(pitches)!=1:return None
    pitch=pitches.pop();size=pitch*h
    if size>min(16*1024*1024,ram_mb*1024*1024//8):return None
    values=[s.replacement(v) for s,v in zip(stores,(w,h,pitch,size))]
    if any(v is None or not 0<=v<=0x7fffffff for v in values):return None
    return values
