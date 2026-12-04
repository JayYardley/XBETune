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
METHODS={0x200,0x204,0x208,0x20c,0x210,0x214,0x30c,0x32c,0x344,0x348,0x358,0x370,0x374,0x378,0x1d7c,0x1d94}
BLENDS={0,1,*range(0x300,0x309),*range(0x8001,0x8005)}
STENCIL_OPS={0,0x1e00,0x1e01,0x1e02,0x1e03,0x150a,0x8507,0x8508}

LAYOUT_METHODS=frozenset((0x200,0x204,0x208,0x20c,0x210,0x214))
LAYOUT_KEYS=("paired_layouts","linear_layouts","swizzled_layouts","explicit_offsets",
             "color_pitch_short","depth_pitch_short","multisampled_layouts")
# Conservative subset of independently recognizable pixel encodings.
# Ambiguous/unsupported formats are not assigned a byte width.
COLOR_BYTES={1:2,2:2,3:2,4:4,5:4,6:4,7:4,8:4,9:1,10:2}
DEPTH_BYTES={1:2,2:4}
SAMPLE_X={0:1,1:2,2:2}

def classify(method,value):
    """None means unrecognized/implausible; empty tuple is a valid neutral setting."""
    if method in (0x200,0x204):
        start,extent=value&0xffff,value>>16
        return () if 1<=extent<=4096 and start+extent<=4096 else None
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
    hits=[];methods=set();writes=[]
    for j in range(count):
        m=method if header&0x40000000 else method+4*j
        if m not in METHODS:return None
        kinds=classify(m,words[i+1+j])
        if kinds is None:return None
        hits.extend(kinds);methods.add(m);writes.append((m,words[i+1+j]))
    return i+1+count,methods,hits,(header>>13)&7,writes

def layout_for(writes):
    """A conditional layout snapshot, never a physical allocation proof.

    Require each clip, format and pitch exactly once on the same subchannel.
    Repeated layout writes could represent different render targets.
    """
    values={}
    for method,value in writes:
        if method not in LAYOUT_METHODS:continue
        if method in values:return None
        values[method]=value
    if not {0x200,0x204,0x208,0x20c}<=values.keys():return None
    x,w=values[0x200]&0xffff,values[0x200]>>16
    y,h=values[0x204]&0xffff,values[0x204]>>16
    fmt=values[0x208];pitch=values[0x20c]
    color=COLOR_BYTES.get(fmt&15);depth=DEPTH_BYTES.get((fmt>>4)&15)
    kind=(fmt>>8)&15;aa=(fmt>>12)&15
    if not color or not depth or kind not in (1,2) or aa not in SAMPLE_X:return None
    return {"x":x,"y":y,"width":w,"height":h,"color_bpp":color,"depth_bpp":depth,
            "layout":kind,"aa":aa,"color_pitch":pitch&0xffff,"depth_pitch":pitch>>16,
            "explicit_offsets":0x210 in values and 0x214 in values}

def pitch_short(layout,width=None):
    """Minimum row capacity for linear surfaces; zero depth pitch is unknown.

    Deliberately exclude swizzled layouts, tiling rules, allocation size,
    DMA object bounds and height/vertical sample coverage.
    """
    if layout["layout"]!=1:return False,False
    pixels=(layout["x"]+(layout["width"] if width is None else width))*SAMPLE_X[layout["aa"]]
    return (layout["color_pitch"]<pixels*layout["color_bpp"],
            bool(layout["depth_pitch"] and layout["depth_pitch"]<pixels*layout["depth_bpp"]))

def sequences(insns):
    # Never infer a command stream from raw constants or stack arguments.
    joins={t for _,_,m,o in insns if m!="call" and (t:=branch_target(m,o)) is not None}
    run=[];previous=None
    def emit(rows):
        words=[r[4] for r in rows];i=0
        while i<len(words):
            start=i;methods=set();hits=[];packets=0;channel=None;writes=[]
            while i<len(words):
                p=packet(words,i)
                if p is None:break
                end,ms,ks,ch,ws=p
                if channel is not None and ch!=channel:break
                channel=ch;i=end;methods.update(ms);hits.extend(ks);writes.extend(ws);packets+=1
            if packets>=2 and len(methods)>=2 and hits:
                yield (rows[start][0],rows[i-1][0]+rows[i-1][1],Counter(hits),layout_for(writes))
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
        layouts=Counter({k:0 for k in LAYOUT_KEYS})
        for _,_,hits,layout in self.runs:
            c.update(hits)
            if layout is None:continue
            layouts["paired_layouts"]+=1
            layouts["linear_layouts" if layout["layout"]==1 else "swizzled_layouts"]+=1
            layouts["explicit_offsets"]+=int(layout["explicit_offsets"])
            layouts["multisampled_layouts"]+=int(layout["aa"]!=0)
            color,depth=pitch_short(layout)
            layouts["color_pitch_short"]+=int(color);layouts["depth_pitch_short"]+=int(depth)
        return {"counts":dict(c),"candidate_runs":len(self.runs),"instructions_examined":self.examined,"truncated":self.truncated,
                "layouts":dict(layouts)}

def summary(res):
    inv=getattr(res,"nv2a_inventory",None)
    return inv.summary() if isinstance(inv,Inventory) else Inventory().summary()

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool:return None
    n=v.get("candidate_runs");examined=v.get("instructions_examined");c=v.get("counts")
    if type(n)!=int or not 0<=n<=MAX_RUNS or type(examined)!=int or not 0<=examined<=MAX_INSNS:return None
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=n*MAX_WORDS for k in KEYS):return None
    if n*4>examined or not n<=sum(c[k] for k in KEYS)<=min(n*MAX_WORDS,examined):return None
    out={"counts":{k:c[k] for k in KEYS},"candidate_runs":n,"instructions_examined":examined,"truncated":v["truncated"]}
    # Accept older reports with no correlated layout inventory.
    if "layouts" in v:
        l=v["layouts"]
        if not isinstance(l,dict) or any(type(l.get(k))!=int or not 0<=l[k]<=n for k in LAYOUT_KEYS):return None
        if l["linear_layouts"]+l["swizzled_layouts"]!=l["paired_layouts"]:return None
        if any(l[k]>l["paired_layouts"] for k in LAYOUT_KEYS):return None
        if any(l[k]>l["linear_layouts"] for k in ("color_pitch_short","depth_pitch_short")):return None
        out["layouts"]={k:l[k] for k in LAYOUT_KEYS}
    return out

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


def layout_compatibility(before,after,res,recipes=()):
    """Compare matching original clip dimensions to proposed display width.

    Association is by dimensions only, not proven ownership. Warn rather
    than block or rewrite. Do not compare a snapshot touched by this plan
    because its original command bytes may no longer describe the result.
    """
    inv=getattr(res,"nv2a_inventory",None)
    if not isinstance(inv,Inventory):return []
    w,h=before.get("width"),before.get("height")
    nw=after.get("width")
    if not all(type(v)==int and 1<=v<=4096 for v in (w,h,nw)) or nw<=w:return []
    out=set()
    for start,end,_,layout in inv.runs:
        if not layout or (layout["width"],layout["height"])!=(w,h) or layout["x"] or layout["y"]:continue
        if any(r.va<end and start<r.va+len(r.new) for r in recipes):continue
        old=pitch_short(layout);new=pitch_short(layout,nw)
        for i,role in enumerate(("color","depth")):
            if not old[i] and new[i]:
                out.add(("inline_"+role+"_pitch_growth","A recognized linear "+role+" surface with matching original dimensions has insufficient row pitch for the proposed width if reused. Trace its actual owner before resizing."))
    return sorted(out)
