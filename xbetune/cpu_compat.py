"""CPU timing compatibility planning, not physical clock control.

Frequency literals are leads only. Neither a matching byte sequence nor a
non-stock hardware declaration authorizes an executable write.
"""
import re,struct
from decimal import Decimal,InvalidOperation

STOCK_HZ=733333333
STOCK_GPU_MHZ=233
MAX_SCAN_BYTES=64*1024*1024
MAX_LEADS=256
def parse_mhz(text):
    """Canonical integral MHz; preserve existing report/hardware identity schema."""
    if not isinstance(text,str) or len(text)>64:raise ValueError("Enter CPU speed in MHz or GHz.")
    s=text.strip().casefold()
    if s in ("unknown","i don't know","i don’t know"):return None
    m=re.fullmatch(r"([0-9]{1,4}(?:[.,][0-9]{1,6})?)\s*(mhz|ghz)?",s)
    if not m:raise ValueError("Enter CPU speed in MHz or GHz, e.g. 925 MHz or 1.4 GHz.")
    try:v=Decimal(m[1].replace(",","."))
    except InvalidOperation:raise ValueError("Invalid CPU speed.")
    if m[2]=="ghz":v*=1000
    if not 100<=v<=2000 or v!=v.to_integral_value():
        raise ValueError("Enter a whole MHz value between 100 and 2000 (e.g. 1.4 GHz).")
    return int(v)

def plan(hardware):
    mhz=hardware.get("cpu_mhz")
    if type(mhz)!=int or not 100<=mhz<=2000:mhz=None
    physical=hardware.get("environment")=="original_xbox"
    # 733 in legacy hardware profiles denotes the nominal stock 733.33 MHz.
    requested=mhz is not None and mhz!=733
    return {"schema":"xbetune-cpu-compatibility-v1","declared_cpu_mhz":mhz,
            "reference_cpu_hz":STOCK_HZ,"target_timing_hz":(STOCK_HZ if mhz==733 else mhz*1000000) if mhz is not None else None,
            "timing_correction_recommended":requested,
            "state":"investigate_nonstock_timing" if requested else "unknown_clock" if mhz is None else "stock_timing",
            "physical_hardware_declared":physical,"clock_measured":False,
            "hardware_clock_change_requested":False,"timing_patch_applied":False,
            "fps_unlock_requested":False,"online_compatibility":"unverified"}

def encodings():
    """Independent hypotheses, not a complete list from the reference article."""
    values={}
    for hz in (733333333,733000000):
        for unit,scale in (("hz",1),("khz",1000),("mhz",1000000)):
            val=hz/scale
            # Coarse integer MHz (733) is too common to scan globally.
            if unit!="mhz":
                for n in {int(val),round(val)}:
                    values.setdefault(struct.pack("<I",n),set()).add("u32_"+unit)
            for fmt,tag in (("<f","f32"),("<d","f64")):
                values.setdefault(struct.pack(fmt,val),set()).add(tag+"_"+unit)
    return values

def inspect(xbe,hardware):
    info=plan(hardware)
    info.update({"leads":[],"bytes_scanned":0,"truncated":False,"evidence":"literal_matches_only"})
    if not info["timing_correction_recommended"]:return info
    patterns=encodings()
    pattern=re.compile(b"|".join(re.escape(v) for v in sorted(patterns,key=lambda v:(-len(v),v))))
    for sec in xbe.sections:
        remaining=MAX_SCAN_BYTES-info["bytes_scanned"]
        if remaining<=0:info["truncated"]=True;break
        available=min(sec.vsize,sec.raw_size)
        if available<=0:continue
        raw=xbe.section_bytes(sec)[:min(remaining,available)]
        info["bytes_scanned"]+=len(raw)
        if len(raw)<available:info["truncated"]=True
        for hit in pattern.finditer(raw):
            if len(info["leads"])>=MAX_LEADS:info["truncated"]=True;return info
            info["leads"].append({"va":sec.vaddr+hit.start(),"section":sec.name,
                "representations":sorted(patterns[hit.group()]),"width":len(hit.group()),
                "executable_section":bool(sec.executable),"semantic_use_verified":False})
    return info

def status_text(hardware):
    p=plan(hardware)
    mhz=p["declared_cpu_mhz"]
    if mhz is None:return "CPU speed unknown. Clock-specific timing correction needs a confirmed CPU speed."
    if not p["timing_correction_recommended"]:return "Stock CPU timing (733 MHz nominal). No CPU timing correction recommended."
    return f"CPU timing compatibility recommended: {mhz} MHz. XBETune will look for timing constants in each XBE. No clock change or FPS unlock is requested. Correction is not yet applied."


def frequency_helpers(xbe,res):
    """Recognize a narrowly defined stdcall 64-bit frequency-output leaf.

    This establishes a returned constant and ABI, not that it is the
    correct timing source for every caller, or that a patch is safe.
    Exact code shape plus independently discovered direct call sites.
    No game-specific addresses, no wholesale constant replacement.
    """
    from .disasm import branch_target
    pattern=re.compile(rb"\x8b\x44\x24\x04\x83\x60\x04\x00\xc7\x00("+re.escape(struct.pack("<I",STOCK_HZ))+b"|"+re.escape(struct.pack("<I",733000000))+rb")\x33\xc0\x40\xc2\x04\x00")
    result=[];scanned=0;truncated=False
    if not all(hasattr(res,k) for k in ("funcs","callers","disasm_function")):
        return {"schema":"xbetune-frequency-helper-leads-v1","helpers":[],"bytes_scanned":0,"truncated":False,"status":"analysis_unavailable"}
    for sec in xbe.sections:
        if not sec.executable or not sec.flags&2:continue
        remaining=MAX_SCAN_BYTES-scanned
        if remaining<=0:truncated=True;break
        raw=xbe.section_bytes(sec)[:min(sec.vsize,sec.raw_size,remaining)]
        scanned+=len(raw)
        for m in pattern.finditer(raw):
            if len(result)>=32:truncated=True;break
            va=sec.vaddr+m.start()
            fn=res.funcs.get(va)
            if fn is None or fn.size<len(m[0]):continue
            decoded=res.disasm_function(va)
            expected=((0,4,"mov"),(4,4,"and"),(8,6,"mov"),(14,2,"xor"),(16,1,"inc"),(17,3,"ret"))
            if tuple((a-va,n,mn) for a,n,mn,_ in decoded[:6])!=expected:continue
            callers=[]
            for parent in sorted(res.callers.get(va,())):
                if len(callers)>=128:truncated=True;break
                f=res.funcs.get(parent)
                if f is None:continue
                for site,target in f.calls:
                    if target!=va:continue
                    if len(callers)>=128:truncated=True;break
                    if any(a==site and n==5 and mn=="call" and branch_target(mn,ops)==va for a,n,mn,ops in res.disasm_function(site)):
                        callers.append(site)
            if not callers:continue
            result.append({"function_va":va,"frequency_immediate_va":va+10,"returned_hz":struct.unpack("<I",m[1])[0],
                           "output_bits":64,"callee_stack_pop_bytes":4,"success_return":1,
                           "decoded_direct_callers":sorted(set(callers)),
                           "classification":"constant_frequency_output_leaf","semantic_use_verified":False,
                           "runtime_patch_eligible":False})
        if len(result)>=32:break
    return {"schema":"xbetune-frequency-helper-leads-v1","helpers":result,"bytes_scanned":scanned,"truncated":truncated,
            "notes":"Recognized output ABI and direct callers only. Review downstream timer use, firmware and initialization before patching."}
