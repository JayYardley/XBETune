from types import SimpleNamespace as N
import struct
from xbetune import fmv_copy_flow as F

LOCK,COPY=0x40000,0x50000

def body(flags=3,pitch="dword ptr [ebp - 8]",dest="dword ptr [ebp - 4]",base=0x20000):
    specs=[(1,"push","ebp"),(2,"mov","ebp, esp"),(3,"sub","esp, 8"),
        (3,"lea","eax, [ebp - 8]"),(2,"push","0"),(2,"push","0"),
        (1,"push","eax"),(1,"push","ebx"),(5,"call",hex(LOCK)),
        (2,"push",str(flags)),(2,"push","0"),(2,"push","0"),(1,"push","ecx"),
        (3,"push",pitch),(3,"push",dest),(1,"push","esi"),(5,"call",hex(COPY)),
        (3,"add","esp, 0x1c"),(1,"leave",""),(1,"ret","")]
    result=[];va=base
    for n,m,o in specs:
        result.append((va,n,m,o));va+=n
    return result

def call_va(a):return a[16][0]

def flow(a,**kw):return F.flow(a,call_va(a),LOCK,COPY,"caller_28",**kw)

def test_correct_pitch_and_dest_for_both_modes():
    for flags in (3,10):
        a=body(flags)
        r=flow(a)
        assert r["conversion_value"]==flags and r["same_local_pitch_and_pointer_lead"]
        assert not r["selector_conversion_link_verified"] and not r["patch_eligible"]

def test_pitch_literal_swapped_pointer_or_unknown_flags_refused():
    assert flow(body(pitch="2560")) is None
    assert flow(body(pitch="dword ptr [ebp - 4]",dest="dword ptr [ebp - 8]")) is None
    assert flow(body(flags=0x80000003)) is None
    assert flow(body(dest="dword ptr [ebp - 12]")) is None

def test_branch_and_cleanup_mismatch_refused():
    a=body()
    assert flow(a,external_joins={a[13][0]}) is None
    a[17]=(a[17][0],3,"add","esp, 0x18")
    assert flow(a) is None
    a=body()
    assert F.flow(a,call_va(a),LOCK,COPY,"callee_28") is None
    a[17]=(a[17][0],1,"nop","")
    assert F.flow(a,call_va(a),LOCK,COPY,"callee_28")

def test_exact_name_and_abi():
    assert F._copy_name("_BinkCopyToBuffer@28")
    assert not F._copy_name("BinkCopyToBufferRect")
    assert not F._copy_name("_BinkCopyToBuffer@40")
    assert F._copy_cleanup([(0,3,"ret","0x1c")])=="callee_28"
    assert F._copy_cleanup([(0,3,"ret","0x18")]) is None

def test_inspection_identity_and_exact_call_bytes():
    a=body();base=a[0][0]
    calls=[(a[8][0],LOCK),(call_va(a),COPY)]
    raw={at:b"\xe8"+struct.pack("<i",t-at-5) for at,t in calls}
    x=N(sha256=lambda:"a"*64,read_va=lambda at,n:raw.get(at,b""))
    sym=N(ltcg=False,base="D3DSurface_LockRect",sig={"conv":"stdcall",
        "params":[{"name":v} for v in F.LOCK_ARGS]})
    res=N(xbe=x,symbols={LOCK:sym},funcs={base:N(size=80,calls=calls,name="movie"),
        COPY:N(size=1,calls=[],name="_BinkCopyToBuffer@28")},
        disasm_function=lambda va:a if va==base else [(COPY,1,"ret","")])
    r=F.inspect(x,res)
    assert len(r["leads"])==1
    raw[call_va(a)]=b"\x90"*5
    assert not F.inspect(x,res)["leads"]
    res.xbe=N(sha256=lambda:"b"*64)
    assert F.inspect(x,res)["status"]=="analysis_identity_unavailable"

def test_separate_leads_cannot_authorize_format_switch():
    r=F.review({"leads":[{"local_format_consumer":{}}]},
        {"leads":[{"conversion_value":3},{"conversion_value":10}]})
    assert r["status"]=="cross_function_format_link_required"
    assert not r["cross_function_format_link_verified"] and not r["patch_eligible"]
