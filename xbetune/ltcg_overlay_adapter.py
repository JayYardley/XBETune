"""Reviewed 5558 Gladiator graphics ABI, independent of scanner names.

Fingerprints cover the complete original code and graphics sections, or
the exact coordinated 720p code-section variant. Expanded storage leaves
both sections identical. Only explicitly reviewed game-side calls are
used; device initialization and terminal error-screen calls are excluded.
No claim of active surface ownership or verified on-screen pixels.
"""
import hashlib
from .patch import PatchError

TEXT=("40c0c122262393b8a9af2158d50461c34621319eded3fcdd1989a0a3fe5878e7",
      "f58e04655d7408630e8c65d4a884210eeea339314174e7ee2dc4eb7533a8f190")
D3D="af984687590026a6f788071bda76b25b57f931be08f6fea5b7f35d2c16cdb2ca"
SWAP=0x1d1640
CLEAR=0x1d18a0
CALLS=((0x116eb0,bytes.fromhex("33c0e88ba70b00")),
       (0x124f30,bytes.fromhex("33c0e80bc70a00")))
DEVICE_SLOT=0x1dea98

def matches(x):
    # No matching based on title ID, build number or sparse signature alone.
    if not any(l.name.upper()=="D3D8LTCG" and l.build==5558 for l in getattr(x,"libs",())):
        return False
    sections={s.name:s for s in x.sections}
    for name,va,n,wanted in ((".text",0x11000,0x13ecd4,TEXT),("D3D",0x1cbb60,0x10884,(D3D,))):
        s=sections.get(name)
        if s is None or s.vaddr!=va or s.raw_size!=n or not s.executable or not s.flags&2:return False
        if hashlib.sha256(x.section_bytes(s)).hexdigest() not in wanted:return False
    return True

def presentation(x,res):
    if not matches(x):return None
    from .engine_experiments import direct_target
    rows=[]
    for va,expected in CALLS:
        if x.read_va(va-2,7)!=expected:raise PatchError("Reviewed LTCG presentation caller differs")
        old,target=direct_target(x,res,va)
        if target!=SWAP or old!=expected[2:]:raise PatchError("Reviewed LTCG presentation destination differs")
        if any(va<v<va+5 for v in set(res.xrefs)|set(res.branch_destinations)):raise PatchError("Referenced LTCG presentation interior")
        rows.append((va,old,target))
    return tuple(rows)

def clear(x):
    if not matches(x):return None
    # Full D3D section fingerprint includes the reviewed Clear function:
    # count/rects/flags/color/Z/stencil are six stack arguments, RET 24;
    # original calls at 0x11726e, 0x119ebe and 0x128c82 use six pushes.
    # Its rectangle clipping uses the active viewport and its x87
    # coordinate conversion requires preserving the caller's FP context.
    if x.read_va(0x1d1c5f,3)!=b"\xc2\x18\x00":raise PatchError("Reviewed LTCG Clear epilogue differs")
    return CLEAR
