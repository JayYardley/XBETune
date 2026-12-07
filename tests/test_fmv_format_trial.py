from types import SimpleNamespace as N
from dataclasses import replace
import pytest
from xbetune import fmv_format_trial as T
from xbetune.patch import PatchSession
from tests.test_fmv_selector import body

def test_exact_immediate_edit_rejects_mismatch_and_referenced_interior():
    x=N(read_va=lambda va,n:b"\x6a\x00",section_of_va=lambda va:N(flags=6,executable=True,vaddr=0x20000,vsize=64,raw_size=64))
    r=N(disasm_function=lambda va:[(va,2,"push","0")],xrefs={},branch_destinations=set())
    assert T.edit_push(x,r,0x20000,0,3)==(0x20000,b"\x6a\x00",b"\x6a\x03")
    r.xrefs={0x20001:[0x30000]}
    assert T.edit_push(x,r,0x20000,0,3) is None
    r.xrefs={};x.read_va=lambda va,n:b"\x6a\x01"
    assert T.edit_push(x,r,0x20000,0,3) is None

def test_exact_atomic_trial_reconstruction_and_no_hd_composition(monkeypatch):
    monkeypatch.setattr(T,"structural",lambda *a:[(0x20000,b"\x6a\x00",b"\x6a\x03"),(0x30000,b"\x6a\x03",b"\x6a\x0a")])
    e=T.candidates(None,None)[0]
    assert e.touched==(T.TOUCH,) and len(e.recipes)==2
    assert e.recipes[0].depends_on==[e.recipes[1].id]
    assert not T.preflight(None,None,e)
    assert T.preflight(None,None,replace(e,recipes=e.recipes[:1]))
    assert T.preflight(None,None,replace(e,key="research-native-720p",target=(1280,720)))
    assert T.preflight(None,None,replace(e,target=(1280,720)))
    assert T.preflight(None,None,replace(e,recipes=(replace(e.recipes[0],new=b"\x6a\x04"),e.recipes[1])))

def test_minimal_helper_refuses_extra_selector_uses():
    a=body()[:7]
    va=a[-1][0]+a[-1][1]
    for o in ("0x60000","0","eax","0","1","dword ptr [ebp + 0xc]","dword ptr [ebp + 8]"):
        a.append((va,1,"push",o));va+=1
    a.extend([(va,5,"call","0x40000"),(va+5,1,"pop","ebp"),(va+6,1,"ret","")])
    lead={"function_va":a[0][0],"compare_va":a[2][0],"join_va":a[7][0],"local_format_consumer":{"call_va":a[14][0]},"result_register":"eax","argument_index":3}
    res=N(disasm_function=lambda va:a)
    assert T.minimal_helper(res,lead)
    a[12]=(a[12][0],1,"push","dword ptr [ebp + 0x14]")
    assert not T.minimal_helper(res,lead)

def test_fmv_unchecked_playback_never_working():
    s={"current":{"directory":"attempt"},"ui_checklists":{"attempt":["gameplay"]}}
    assert T.outcome(s,{"outcome":"works"})["outcome"]=="unknown"
    s["ui_checklists"]["attempt"].append("fmv")
    assert T.outcome(s,{"outcome":"works"})["outcome"]=="works"
    assert T.outcome(s,{"outcome":"freeze"})["outcome"]=="freeze"

def test_runtime_evidence_required(monkeypatch):
    x=N(sha256=lambda:"a"*64)
    monkeypatch.setattr(T,"candidates",lambda *a:["trial"])
    assert not T.eligible(x,None,{"source_sha256":"a"*64})
    monkeypatch.setattr(T,"baseline",lambda _:True)
    assert not T.eligible(x,None,{"source_sha256":"b"*64})
    assert T.eligible(x,None,{"source_sha256":"a"*64})==["trial"]

def test_continuous_matching_pair_not_future_generation():
    from xbetune import fmv_continuous as C
    from tests.test_fmv_continuous import sample,release
    from tests.test_fmv_resource_trace import CREATE,VIEW,LOCK,COPY
    v=C.summarize(sample([CREATE,VIEW,LOCK,COPY]))
    assert v["recent_compatible_32bit_pairs"]==1 and C.clean(v)==v
    assert C.summarize(sample([LOCK,COPY,CREATE,VIEW]))["recent_compatible_32bit_pairs"]==0
    assert C.summarize(sample([CREATE,VIEW,release(VIEW[3]),LOCK,COPY]))["recent_compatible_32bit_pairs"]==0
    v["recent_compatible_32bit_pairs"]=2
    assert C.clean(v) is None


@pytest.mark.parametrize("shape",["single","multiple","register","mixed_register_values","address_escape","wide_push"])
def test_complete_synthetic_xbe_discovery_atomic_trial(monkeypatch,shape):
    """Real decoded bytes and mapped slots; supply synthetic symbol identities."""
    import struct
    from xbetune import disasm as D
    from xbetune.xbe import Xbe
    from xbetune.runtime_graphics import checked_session
    from tests.synth import build
    if D.capstone is None:pytest.skip("Capstone unavailable")
    raw=bytearray(build())
    raw[0x1000:0x2000]=bytes(0x1000)
    tex,surf=0x13300,0x13304
    raw[0x3300:0x3308]=bytes(8)
    caller,helper,view,copy,cleanup=range(0x11000,0x11500,0x100)
    create,access,lock,bink,release,bind=range(0x11500,0x11b00,0x100)
    blocks={}
    def u(v):return struct.pack("<I",v)
    def call(base,code,target):
        return code+b"\xe8"+struct.pack("<i",target-base-len(code)-5)
    def push_slot(a):return b"\xff\x35"+u(a)
    def put(va,code):
        raw[va-0x10000:va-0x10000+len(code)]=code
        blocks[va]=D.disasm(code,va)
    def create_caller(va,selector):
        put(va,call(va,selector+b"\x6a\x00\x68"+u(480)+b"\x68"+u(640),helper)+b"\x83\xc4\x10\xc3")
    create_caller(caller,b"\x31\xdb\x53" if shape in ("register","mixed_register_values") else b"\x6a\x00")
    if shape!="single":
        create_caller(0x11b00,b"\x6a\x01" if shape=="mixed_register_values" else b"\x66\x6a\x00" if shape=="wide_push" else b"\x6a\x00")
    if shape=="address_escape":raw[0x3500:0x3504]=u(helper)
    prefix=bytes.fromhex("55 8b ec 83 7d 14 03 74 07 b8 1e000000 eb 05 b8 11000000")
    args=b"\x68"+u(tex)+bytes.fromhex("6a00 50 6a00 6a01 ff750c ff7508")
    put(helper,call(helper,prefix+args,create)+b"\x5d\xc3")
    put(view,call(view,b"\x6a\x00"+push_slot(tex),access)+b"\xa3"+u(surf)+b"\xc3")
    c=call(copy,bytes.fromhex("55 8bec 83ec08 8d45f8 6a00 6a00 50")+push_slot(surf),lock)
    c+=bytes.fromhex("6a03 6a00 6a00")+b"\x68"+u(480)+bytes.fromhex("ff75f8 ff75fc ff7508")
    put(copy,call(copy,c,bink)+bytes.fromhex("83c41c c9 c3"))
    c=call(cleanup,push_slot(tex)+b"\x6a\x00",bind)
    c=call(cleanup,c+push_slot(surf),release)
    c=call(cleanup,c+push_slot(tex),release)
    put(cleanup,c+b"\xc3")
    for va,n in ((create,28),(access,8),(lock,16),(release,4),(bind,8)):
        put(va,b"\xc2"+struct.pack("<H",n))
    put(bink,b"\xc3")
    x=Xbe(raw)
    names={create:("D3DDevice_CreateTexture",("Width","Height","Levels","Usage","Format","Pool","ppTexture")),
        access:("D3DTexture_GetSurfaceLevel2",("pThis","Level")),
        lock:("D3DSurface_LockRect",("pThis","pLockedRect","pRect","Flags")),
        release:("D3DResource_Release",("pThis",)),
        bind:("D3DDevice_SetTexture",("Stage","pTexture"))}
    symbols={va:N(base=name,ltcg=False,sig={"conv":"stdcall","params":[{"name":k} for k in args]})
             for va,(name,args) in names.items()}
    funcs={}
    for va,ins in blocks.items():
        funcs[va]=N(va=va,size=ins[-1][0]+ins[-1][1]-va,
            name=names[va][0] if va in names else "BinkCopyToBuffer" if va==bink else None,
            calls=[(a,D.branch_target(m,o)) for a,n,m,o in ins if m=="call"])
    def func_at(va):return next((f for f in funcs.values() if f.va<=va<f.va+f.size),None)
    def decoded(va):
        f=func_at(va)
        return blocks[f.va] if f else []
    branches={t for ins in blocks.values() for _,_,m,o in ins if m!="call" and (t:=D.branch_target(m,o)) is not None}
    res=N(xbe=x,funcs=funcs,symbols=symbols,func_at=func_at,disasm_function=decoded,
        xrefs={},branch_destinations=branches,findings=[])
    exps=T.candidates(x,res)
    if shape in ("mixed_register_values","address_escape","wide_push"):
        assert not exps;return
    assert len(exps)==1
    e=exps[0]
    if shape=="register":
        assert [r.expected for r in e.recipes]==[b"\x83\x7d\x14\x03",b"\x6a\x03"]
        assert [r.new for r in e.recipes]==[b"\x83\x7d\x14\x00",b"\x6a\x0a"]
    else:
        n=2 if shape=="multiple" else 1
        assert [r.expected for r in e.recipes]==[b"\x6a\x00"]*n+[b"\x6a\x03"]
        assert [r.new for r in e.recipes]==[b"\x6a\x03"]*n+[b"\x6a\x0a"]
    assert all(set(r.depends_on)=={v.id for v in e.recipes if v.id!=r.id} for r in e.recipes)
    for i in range(len(e.recipes)):
        assert T.preflight(x,res,replace(e,recipes=e.recipes[:i]+e.recipes[i+1:]))
    assert T.preflight(x,res,e)==[]
    trial=checked_session(x,e.recipes)
    assert trial.xbe.sha256()!=x.sha256()
    assert all(trial.xbe.read_va(r.va,len(r.new))==r.new for r in e.recipes)
    assert bytes(x.data)==bytes(raw)
    res.xrefs={helper:[0x11c00]}
    assert not T.candidates(x,res)
