import struct
from types import SimpleNamespace
from xbetune import allocation_caller_paths as C,allocation_failure_paths as F
from xbetune.disasm import disasm
from xbetune.xbe import Xbe
from tests.test_allocation_dependencies import image
from tests.synth import TEXT,RDATA

def make(tail,outer=None):
    x,_,_=image();target=TEXT+0x200;caller=TEXT+0x300
    callee=b"\xb8\x00\x00\x00\x80\xc3"
    def call(a,t):return b"\xe8"+struct.pack("<i",t-a-5)
    code=call(caller,target)+tail
    items={target:callee,caller:code}
    if outer is not None:items[TEXT+0x400]=call(TEXT+0x400,caller)+outer
    raw=bytearray(x.data)
    for a,body in items.items():raw[0x1000+a-TEXT:0x1000+a-TEXT+len(body)]=body
    x=Xbe(bytes(raw));funcs={a:SimpleNamespace(size=len(body),calls=[]) for a,body in items.items()}
    funcs[caller].calls=[(caller,target)]
    callers={target:{caller}}
    if outer is not None:
        funcs[TEXT+0x400].calls=[(TEXT+0x400,caller)]
        callers[caller]={TEXT+0x400}
    res=SimpleNamespace(funcs=funcs,callers=callers,branch_destinations=set(),disasm_function=lambda a:disasm(items[a],a))
    return x,res,target,caller

def test_explicit_value_and_caller_check():
    x,res,target,caller=make(b"\x89\xc1\x81\xf9\x00\x00\x00\x80\x74\x01\xc3\xc3")
    assert F.walk(x,res.disasm_function(target),target,set(),detail=True)==("constant",0,0x80000000)
    s=C.summary(x,res,[(target,0x80000000)])
    assert s["counts"]["checked_branch"]==s["branch_taken"]==1
    assert C.clean(s)==s
    assert C.clean({**s,"branch_taken":0}) is None
    s=C.summary(x,res,[(target,0)])
    assert s["branch_fallthrough"]==1

def test_forward_and_discard_and_next_allocation():
    x,res,target,_=make(b"\x90\xc3",b"\x31\xc0\xc3")
    s=C.summary(x,res,[(target,0)])
    assert s["counts"]["propagated"]==s["counts"]["overwritten"]==s["second_level_edges"]==1
    x,res,target,_=make(b"\x68\x00\x00\x20\x00\xff\x15"+struct.pack("<I",RDATA+8)+b"\xc3")
    assert C.summary(x,res,[(target,0)])["counts"]["allocation_without_check"]==1
    x,res,target,caller=make(b"\x31\xc0\xc3")
    res.branch_destinations.add(caller+5)
    assert C.summary(x,res,[(target,0)])["counts"]["unresolved"]==1
