import struct
from types import SimpleNamespace as NS
from xbetune import pipeline_state_inventory as P
from xbetune.symbols import SIGS

def test_original_pipeline_calls_and_build_specific_texture_indices():
    for build in (3911,5933):
        memory={};ins=[];calls=[];va=0x11000
        def emit(m,o,raw):
            nonlocal va
            ins.append((va,len(raw),m,o));memory[va]=raw;va+=len(raw)
        addresses={P.GENERIC:0x20000,P.TEXTURE:0x21000,"D3DDevice_SetRenderState_ZEnable":0x22000}
        def call(name,args):
            for v in reversed(args):emit("push",hex(v),b"\x68"+struct.pack("<I",v))
            target=addresses[name];calls.append((va,target));emit("call",hex(target),b"\xe8"+struct.pack("<i",target-va-5))
        call(P.GENERIC,[59,1]);call(P.GENERIC,[64,0]);call("D3DDevice_SetRenderState_ZEnable",[0])
        call(P.TEXTURE,[0,10 if build==3911 else 0,3]);call(P.TEXTURE,[4,0,3])
        x=NS(sha256=lambda:"a"*64,libs=[NS(name="D3D8",build=build,debug_build=False)],read_va=lambda a,n:memory.get(a))
        sy={v:NS(base=k,ltcg=False,sig=SIGS[k]) for k,v in addresses.items()}
        r=NS(xbe=x,symbols=sy,funcs={0x11000:NS(size=va-0x11000,calls=calls)},disasm_function=lambda a:ins,branch_destinations=set())
        out=P.inventory(x,r)
        assert [(v["field"],v["literal_value"]) for v in out["rows"]]==[("alpha_blend",1),("depth_write",0),("depth_test",0),("address_u",3)]
        assert not out["active_state_verified"] and not out["draw_authorized"]
        r.branch_destinations.add(calls[0][0])
        assert not any(v["field"]=="alpha_blend" for v in P.inventory(x,r)["rows"])
        memory[calls[1][0]]=b"\x90"*5
        assert not any(v["field"]=="depth_write" for v in P.inventory(x,r)["rows"])
