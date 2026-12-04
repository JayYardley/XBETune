"""Positive NV2A address/shape observations, not an allocation ledger.

Formats match xemu 0.8.139's hw/xbox/nv2a/trace-events (pinned upstream
aa54c34cae1c09410d74c69a44210a9867fe2d16). A host surface creation or
invalidation is not a guest allocation or release. Never derive safe
aliasing, residency, concurrent use, tiling size or savings from these.
"""
from collections import Counter
import re

MAX_GROUPS=1024
MAX_SHAPES=64
MAX_INTERVALS=4096
MAX_VRAM=256*1024*1024
TARGET=re.compile(r'Target:\s*\[\s*(COLOR|ZETA)\s*@\s*0x([0-9a-f]{1,8})\s*\]\s*\((ln|sz)\)\s*aa:(\d+)\s+clip:x=(\d+),w=(\d+),y=(\d+),h=(\d+)',re.I)
CREATE=re.compile(r'\b(Create|Match):\s*\[\s*(COLOR|ZETA)\s*@\s*0x([0-9a-f]{1,8})\s*\((\d+)x(\d+)\)\]\s*\((ln|sz)\)\s*aa:(\d+),?\s+clip:x=(\d+),w=(\d+),y=(\d+),h=(\d+),p=(\d+)',re.I)
TRANSFER=re.compile(r'\[(GPU->RAM|RAM->GPU)\]\s*(COLOR|ZETA)\s*\((ln|lin|sz)\)\s*surface\s*@\s*0x([0-9a-f]{1,8})\s*\(w=(\d+),h=(\d+),p=(\d+),bpp=(\d+)\)',re.I)

EVENTS=("nv2a_pgraph_surface_create_color","nv2a_pgraph_surface_create_zeta",
        "nv2a_pgraph_surface_match_color","nv2a_pgraph_surface_match_zeta",
        "nv2a_pgraph_surface_upload","nv2a_pgraph_surface_download",
        "nv2a_pgraph_surface_invalidated")

def union_size(ranges):
    end=0;total=0
    for a,b in sorted(ranges):
        if a>=end:total+=b-a
        elif b>end:total+=b-end
        end=max(end,b)
    return total

def summarize(log):
    groups={};intervals=set();events=Counter();truncated=False;invalid=0
    def group(addr):
        nonlocal truncated
        if addr not in groups:
            if len(groups)>=MAX_GROUPS:truncated=True;return None
            groups[addr]={"shapes":set(),"bindings":set(),"layouts":set(),"pitches":set(),"transfers":0,"targets":0,"creates":0,"matches":0}
        return groups[addr]
    def add(g,key,value):
        nonlocal truncated
        if len(g[key])>=MAX_SHAPES and value not in g[key]:truncated=True;return
        g[key].add(value)
    def observe(addr,kind,layout,w,h,pitch,event):
        nonlocal invalid
        if not 0<=addr<MAX_VRAM or not 1<=w<=8192 or not 1<=h<=8192 or (pitch is not None and not 1<=pitch<=1048576):
            invalid+=1;return None
        g=group(addr)
        if g is None:return None
        add(g,"bindings",kind.lower());add(g,"layouts",layout.lower());add(g,"shapes",(event,w,h))
        if pitch is not None:add(g,"pitches",pitch)
        g[event]+=1;events[event]+=1
        return g
    for line in log.splitlines():
        if len(line)>8192:continue
        if re.search(r"[0-9]{11,}",line):continue
        m=TARGET.search(line)
        if m:
            kind,addr,layout,aa,x,w,y,h=m.groups()
            observe(int(addr,16),kind,layout,int(w),int(h),None,"targets");continue
        m=CREATE.search(line)
        if m:
            action,kind,addr,w,h,layout,aa,x,cw,y,ch,p=m.groups()
            observe(int(addr,16),kind,layout,int(w),int(h),int(p),"creates" if action.lower()=="create" else "matches");continue
        m=TRANSFER.search(line)
        if m:
            direction,kind,layout,addr,w,h,p,bpp=m.groups()
            addr=int(addr,16);w,h,p,bpp=map(int,(w,h,p,bpp));layout="ln" if layout.lower()=="lin" else layout.lower()
            g=observe(addr,kind,layout,w,h,p,"transfers")
            if g is None:continue
            # Only explicit linear transfer geometry, no swizzled or
            # guessed AA extent. The touched range omits trailing padding.
            if layout.lower()=="ln" and bpp in (1,2,4,8) and p>=w*bpp:
                end=addr+(h-1)*p+w*bpp
                if end<=MAX_VRAM:
                    if len(intervals)>=MAX_INTERVALS and (addr,end) not in intervals:truncated=True
                    else:intervals.add((addr,end))
                else:invalid+=1
    invalidated=Counter()
    for match in re.finditer(r"\bnv2a_pgraph_surface_invalidated\s+0x([0-9a-f]{1,8})\b",log,re.I):
        addr=int(match[1],16)
        if addr in groups:invalidated[addr]+=1
    rows=[]
    for addr,g in sorted(groups.items()):
        dims={tuple(v[1:]) for v in g["shapes"]}
        rows.append({"address":addr,"bindings":sorted(g["bindings"]),"layouts":sorted(g["layouts"]),
                     "observed_shapes":[{"event":e,"width":w,"height":h} for e,w,h in sorted(g["shapes"])],
                     "observed_pitches":sorted(g["pitches"]),
                     "host_binding_invalidations":invalidated[addr],
                     "distinct_dimensions":len(dims),"address_reused_for_different_dimensions":len(dims)>1,
                     **{k:g[k] for k in ("targets","creates","matches","transfers")}})
    # Do not sum one shape for each logical observation. Union is across
    # the sampled run, NOT simultaneously live bytes, and intervals span
    # intervening row padding. No allocation provenance is implied.
    return {"schema":"xbetune-nv2a-address-observation-v1","events":dict(events),"unique_addresses":len(rows),
            "addresses_with_multiple_dimensions":sum(r["address_reused_for_different_dimensions"] for r in rows),
            "addresses_with_color_and_depth":sum(len(r["bindings"])>1 for r in rows),
            "observed_linear_transfer_range_union_bytes":union_size(intervals) if intervals else None,
            "distinct_linear_transfer_ranges":len(intervals),"invalid_observations":invalid,
            "truncated":truncated or len(rows)>128,"address_groups":rows[:128],
            "allocation_ownership_verified":False,"live_peak_bytes":None,"safe_memory_savings_bytes":None,
            "warning":"Address/shape reuse is a lead, not proof of allocation aliasing, concurrent lifetime, native resolution, or recoverable RAM."}
