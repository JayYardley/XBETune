"""Bounded static timing inventory, never a proven FPS or game-speed measurement."""
import struct
from collections import Counter
from .disasm import split_ops,parse_mem,branch_target
from .research_patch import _checked_immediate

MAX_INSNS=4000000
MAX_LEADS=256
CLOCKS={126:"performance_counter",127:"performance_frequency",99:"delay_execution"}
STEPS={struct.pack("<f",1.0/n):n for n in (20,25,30,50,60,120)}
KINDS=("linked_interval","unlinked_interval","performance_counter","performance_frequency","delay_execution","timestamp_read","presentation_call","timing_loop_lead","fixed_step_lead")

class Inventory:
    def __init__(self):
        self.leads=[];self.seen=set();self.insns=0;self.truncated=False
    def add(self,kind,va,fn,**data):
        key=(kind,va)
        if key in self.seen:return
        if len(self.leads)>=MAX_LEADS:self.truncated=True;return
        self.seen.add(key)
        self.leads.append({"kind":kind,"va":va,"function":fn,**data})
    def instructions(self,x,fn,ins):
        """Reuse the analyzer's existing decode, not a second full sweep."""
        remaining=MAX_INSNS-self.insns
        if len(ins)>remaining:self.truncated=True
        selected=ins[:max(0,remaining)]
        self.insns+=len(selected)
        timing=any(o in CLOCKS for _,o,_ in fn.kernel_calls)
        for va,_,m,_ in selected:
            if m=="rdtsc" or m=="rdtscp":
                self.add("timestamp_read",va,fn.va);timing=True
        if not timing:return
        # Timing-context FP arithmetic referencing exact float seconds. This
        # might be unrelated to simulation, even with nearby clock calls.
        for va,_,m,ops in selected:
            if m not in ("fld","fmul","fdiv","fadd","fsub","movss","mulss","divss","addss","subss","comiss","ucomiss","fcom","fcomp"):continue
            for op in split_ops(ops):
                if "[" not in op:continue
                mem=parse_mem(op)
                if not mem:continue
                base,index,_,disp=mem
                if base is not None or index is not None:continue
                sec=x.section_of_va(disp)
                if not sec or sec.executable or disp+4>sec.vaddr+min(sec.vsize,sec.raw_size):continue
                raw=x.read_va(disp,4)
                if raw in STEPS:self.add("fixed_step_lead",va,fn.va,nominal_hz=STEPS[raw])
        # Local clock activity inside the actual decoded loop is stronger
        # evidence than a timer somewhere else in the same function.
        from .frame_topology import loop_regions
        for loop in loop_regions(fn,selected):
            if loop["conditional"] and loop["clock_inside"] and loop["comparison_inside"]:
                self.add("timing_loop_lead",loop["end"],fn.va,clock_inside=True)
        # Retain broader timing-context leads separately in the local details.
        # They are not proof of throttling.
        for i,(va,_,m,ops) in enumerate(selected):
            if not m.startswith("j") or m=="jmp":continue
            dest=branch_target(m,ops)
            if dest is None or not fn.va<=dest<va:continue
            if any(dest<=a<va and op in ("cmp","test","comiss","ucomiss","fcom","fcomp") for a,_,op,_ in selected[max(0,i-12):i]):
                self.add("timing_loop_lead",va,fn.va)
    def finish(self,x,res):
        # Imported timer calls and linked presentation evidence are already
        # available independently of the bounded instruction inventory.
        for fn in res.funcs.values():
            for va,ordinal,_ in fn.kernel_calls:
                if ordinal in CLOCKS:self.add(CLOCKS[ordinal],va,fn.va)
            for va,target in fn.calls:
                callee=res.funcs.get(target)
                name=((callee.name or "") if callee else "").lower().replace("_","")
                if "d3d" in name and any(v in name for v in ("present","swap")):
                    self.add("presentation_call",va,fn.va)
        for f in res.findings:
            if f.category!="resolution_setup":continue
            for site in f.data.get("sites",()):
                if site.get("role")!="FullScreen_PresentationInterval" or not _checked_immediate(x,site):continue
                val=site["imm"]
                if val not in (0,1,2,3,0x80000000):continue
                linked=f.data.get("linked")
                self.add("linked_interval" if linked else "unlinked_interval",site["imm_va"],f.func_va,interval=val)
        self.leads.sort(key=lambda v:(v["kind"],v["va"]))
        return self
    def summary(self):
        counts=Counter(v["kind"] for v in self.leads)
        return {"counts":{k:counts[k] for k in KINDS},"truncated":self.truncated,"instructions_scanned":self.insns}

def summary(res):
    inv=getattr(res,"timing_inventory",None)
    return inv.summary() if isinstance(inv,Inventory) else None

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool:return None
    counts=v.get("counts");n=v.get("instructions_scanned")
    if type(n)!=int or not 0<=n<=MAX_INSNS or not isinstance(counts,dict) or any(type(counts.get(k))!=int or not 0<=counts[k]<=MAX_LEADS for k in KINDS) or sum(counts[k] for k in KINDS)>MAX_LEADS:return None
    return {"counts":{k:counts[k] for k in KINDS},"truncated":v["truncated"],"instructions_scanned":n}

def describe(res):
    inv=getattr(res,"timing_inventory",None)
    if not isinstance(inv,Inventory):return "Scan the game to collect timing evidence."
    lines=["Static timing evidence — not measured FPS or a proven frame limiter.",
           "Presentation interval changes can affect gameplay speed. Never change time steps or delays from these leads alone.",
           f"Instructions examined: {inv.insns:,}"+(" (inventory incomplete)" if inv.truncated else "")]
    lines.extend(f"{k.replace('_',' ')}: {n}" for k,n in inv.summary()["counts"].items())
    for row in inv.leads[:80]:
        detail=f" interval={row['interval']:#x}" if "interval" in row else f" candidate 1/{row['nominal_hz']} second constant" if "nominal_hz" in row else ""
        if row["kind"]=="timing_loop_lead":detail+=" (clock inside loop)" if row.get("clock_inside") else " (clock elsewhere in function)"
        lines.append(f"{row['kind'].replace('_',' ')} @ 0x{row['va']:X}"+detail)
    return "\n".join(lines)
