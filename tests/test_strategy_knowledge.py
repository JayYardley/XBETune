from types import SimpleNamespace
import struct
from xbetune import strategy_knowledge as S,reports as R
from xbetune.fingerprint import fingerprint
from xbetune.patch import Recipe
from xbetune.disasm import disasm
from tests.test_auto_pipeline import HW

def candidate(base):
    raw=b"\x55\x8b\xec\x90\x90\x90\xb8"+struct.pack("<I",640)+b"\x5d\xc3"
    ins=disasm(raw,base)
    class X:
        kernel_imports={}
        def section_of_va(self,va):return object() if base<=va<base+len(raw) else None
        def read_va(self,va,n):return raw[va-base:va-base+n]
    x=X();f=SimpleNamespace(va=base,size=len(raw),fp=fingerprint(ins))
    res=SimpleNamespace(funcs={base:f},func_at=lambda va:f,disasm_function=lambda va:ins)
    recipes=(Recipe("test","test",base+7,struct.pack("<I",640),struct.pack("<I",1280)),)
    exp=SimpleNamespace(ready=True,touched=("present-structure",),target=(1280,720),recipes=recipes,key="research-present-structure-"+R.plan_hash(recipes)[:16])
    return x,res,exp

def test_relocation_and_ambiguity():
    x,res,exp=candidate(0x20000);sig=S.Index(x,res).signature(exp)
    assert sig and S.clean(sig)==sig
    x2,res2,exp2=candidate(0x40000)
    assert S.Index(x2,res2).signature(exp2)==sig
    res.funcs[0x30000]=res.funcs[0x20000]
    assert S.Index(x,res).signature(exp) is None

def test_bounded_hints_and_conflicts():
    sig={"schema":S.SCHEMA,"kind":"present-structure","signature":"a"*64}
    def make(src,outcome="works"):
        return R.manifest_report({"source_sha256":src,"patched_sha256":"b"*64,"plan_sha256":"c"*64,
            "stage":"research-present-structure-"+"c"*16,"target_resolution":[1280,720],"strategy_signature":sig},
            {"outcome":outcome,"baseline":"yes","environment":"original_xbox"},HW)
    r=make("d"*64)
    assert r["strategy_signature"]==sig
    assert S.rank_hint(sig,[r,r],"e"*64,HW)==2
    assert S.rank_hint(sig,[r,make("d"*64,"freeze")],"e"*64,HW)==0
    assert S.rank_hint(sig,[r],"d"*64,HW)==0
    assert S.rank_hint(sig,[r],"e"*64,{**HW,"ram_mb":128})==0
    assert S.rank_hint(sig,[make(str(i)*64) for i in range(1,9) if i!=2],"e"*64,HW)==6
