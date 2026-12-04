import pytest,struct
from dataclasses import replace
from xbetune import multi_arena as M,arena_multi,arena_capacity
from xbetune.patch import Recipe
from xbetune.analysis import Analyzer
from xbetune.xbe import Xbe
from tests.test_arena_multi import two_writers
from tests.synth import DATA

def fixture():
    x,_=two_writers()
    raw=bytearray(x.data)
    raw[0x1300:0x1600]=raw[0x1000:0x1300]
    for k in range(3):
        old=struct.pack("<I",DATA+0xc00+4*k)
        new=struct.pack("<I",DATA+0xc20+4*k)
        raw[0x1300:0x1600]=raw[0x1300:0x1600].replace(old,new)
    # Enlarge both independently recognized arenas.
    for off in (0x1000,0x1300):
        raw[off:off+0x100]=raw[off:off+0x100].replace(struct.pack("<I",4096),struct.pack("<I",16*M.H.MIB))
    x=Xbe(bytes(raw));res=Analyzer(x,symbols=False).run()
    groups=arena_multi.groups(x,res)
    assert len(groups)==2
    parts=[]
    for a,_ in groups:
        ins=res.disasm_function(a.call);i=next(i for i,row in enumerate(ins) if row[0]==a.call)
        old=struct.pack("<I",a.capacity);new=struct.pack("<I",a.capacity-M.H.MIB)
        key=f"arena-reduction-{a.call:x}"
        recipes=(Recipe(key+"-size","size",ins[i-1][0]+1,old,new,group=key,depends_on=[key+"-end"]),
                 Recipe(key+"-end","extent",ins[i+3][0]+2,old,new,group=key,depends_on=[key+"-size"]))
        parts.append((a,recipes,{"ram_mib":64,"nominal_reduction_bytes":M.H.MIB,"estimated_extra_video_bytes":6*M.H.MIB},{"proposed_test_capacity_bytes":a.capacity-M.H.MIB},{}))
    return x,res,parts

def test_exact_two_arena_composition():
    x,res,parts=fixture()
    ids,session,recipes=M.compose(x,res,parts)
    assert len(recipes)==4 and ids["nominal_reduction_bytes"]==2*M.H.MIB
    assert ids["estimated_extra_video_bytes"]==6*M.H.MIB
    assert all(a.capacity==15*M.H.MIB for a in arena_capacity.scan(session.xbe,Analyzer(session.xbe,symbols=False).run())[0])
    with pytest.raises(ValueError,match="independent"):M.compose(x,res,[parts[0],parts[0]])
    session.rollback_all();assert session.xbe.data==x.data

def test_component_paths_are_restricted(tmp_path):
    for path in ("../pair/guided-session-a.json","multi-heap/pair/guided-session-a.json","pair/other.json","pair/guided-session-a.json"):
        with pytest.raises(ValueError):M.local_session(tmp_path,path)
