import struct
import pytest
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from xbetune import compact_overlay as C
from xbetune.patch import PatchError

def test_compact_size_and_clear_budget():
    code,n=C.blob(0x11000,0x12000,0x13000,0x14000,0x14004,0x14008,0x15000,16,16,2)
    state=C.initial_state(16,16,2)
    assert len(code)<=4096 and len(state)<=4096
    assert len(code)+len(state)<8192
    ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code[:n],0x11000))
    assert sum(i.size for i in ins)==n
    assert sum(i.mnemonic=="call" and i.op_str=="0x13000" for i in ins)==1
    assert struct.unpack_from("<I",state,28)[0]==len(C.labels(16,16,2))
    with pytest.raises(PatchError):C.blob(0x11000,0x12000,0x13000,0x14000,0x14004,0x14008,0x15000,16,16,3)
    with pytest.raises(PatchError):C.blob(0x11000,0x12000,0x13000,0x14000,0x14004,0x14008,0x15000,16,16,2,3)

@pytest.mark.parametrize("observability",[True,False])
@pytest.mark.parametrize("stats_ok",[True,False])
@pytest.mark.parametrize("mode",["basic","advanced"])
def test_execute_cached_overlay(stats_ok,mode,observability):
    u=pytest.importorskip("unicorn")
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EFLAGS)
    cave,target,clear,thunk,state=0x11000,0x14000,0x15000,0x16000,0x17000
    qpc,qpf,stats=0x1a000,0x1a100,0x1a200
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000);em.mem_map(0x30000,0x10000)
    code,_=C.blob(cave,target,clear,thunk,thunk+4,thunk+8,state,16,16,2,mode=mode,observability=observability)
    initial=C.initial_state(16,16,2,mode,observability=observability)
    assert cave+len(code)<=target and state+len(initial)<=qpc
    em.mem_write(state,initial);em.mem_write(cave,code)
    em.mem_write(thunk,struct.pack("<III",qpc,qpf,stats))
    em.mem_write(qpc,b"\xc3");em.mem_write(qpf,b"\xc3");em.mem_write(stats,b"\xc2\x04\x00");em.mem_write(clear,b"\xc2\x18\x00")
    regs=(UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI)
    values=(11,22,33,44,55,66,77);sp=0x3f000;calls=[];drawn=[];frame=0
    def hook(machine,address,size,user):
        if address not in (qpc,qpf,stats,clear):return
        calls.append(address);esp=machine.reg_read(UC_X86_REG_ESP)
        if address==qpc:
            tick=(1<<32)-100+frame*250
            machine.reg_write(UC_X86_REG_EAX,tick&0xffffffff);machine.reg_write(UC_X86_REG_EDX,tick>>32)
        elif address==qpf:
            machine.reg_write(UC_X86_REG_EAX,1000);machine.reg_write(UC_X86_REG_EDX,0)
        elif address==stats:
            buf=struct.unpack("<I",bytes(machine.mem_read(esp+4,4)))[0]
            assert bytes(machine.mem_read(buf,36))==struct.pack("<I",36)+bytes(32)
            machine.mem_write(buf,struct.pack("<9I",36,16384,2048,0,0,0,0,0,0))
            machine.reg_write(UC_X86_REG_EAX,0 if stats_ok else 1)
        else:
            n,ptr,flags,color,z,stencil=struct.unpack("<6I",bytes(machine.mem_read(esp+4,24)))
            fixed=len(C.labels(16,16,2,mode))
            assert fixed<=n<=fixed+21*len(C.mode_sources(mode))+(C.HISTORY_COUNT if mode=="advanced" else 0)
            assert (ptr,flags,color,z,stencil)==(state+C.header(mode),C.COLOR_FLAGS,C.COLOR,0,0)
            rects=list(struct.iter_unpack("<4i",bytes(machine.mem_read(ptr,16*n))))
            assert all(16<=a<b<=16+192 and 16<=c<d<=16+C.strip_height(mode)*2 for a,c,b,d in rects)
            drawn.append(rects)
        # Simulate volatile register/flag clobbers for the renderer.
        if address==clear:
            for reg in regs[:3]:machine.reg_write(reg,0xdeadbeef)
            machine.reg_write(UC_X86_REG_EFLAGS,0x242)
    em.hook_add(u.UC_HOOK_CODE,hook)
    for frame in range(9):
        for reg,value in zip(regs,values):em.reg_write(reg,value)
        em.reg_write(UC_X86_REG_ESP,sp);em.reg_write(UC_X86_REG_EFLAGS,0x203)
        em.emu_start(cave,target,count=5000)
        assert em.reg_read(UC_X86_REG_ESP)==sp
        assert tuple(em.reg_read(reg) for reg in regs)==values
        assert em.reg_read(UC_X86_REG_EFLAGS)&0x8d5==0x203&0x8d5
    assert calls.count(clear)==9 and calls.count(qpf)==1 and calls.count(qpc)==(9 if mode=="advanced" else 3) and calls.count(stats)==3
    assert drawn[0]==drawn[1]==drawn[2]==drawn[3] and drawn[4]==drawn[5]==drawn[6]==drawn[7]
    h=struct.unpack("<8I",bytes(em.mem_read(state,32)))
    assert h[0]==0 and h[5]==4 and h[6]==(8 if stats_ok else 0xffffffff)
    assert drawn[4]!=drawn[0]
    if observability:
        offset=C.observation_offset(16,16,2,mode)
        assert struct.unpack("<III",bytes(em.mem_read(state+offset,12)))==(9,9,9)

    if mode=="advanced":
        assert struct.unpack("<II",bytes(em.mem_read(state+32,8)))==((64,8) if stats_ok else (0xffffffff,0xffffffff))
        assert struct.unpack("<4I",bytes(em.mem_read(state+C.FRAME_MS,16)))==(250,0xffffffff,0xffffffff,0xffffffff)
        hist=struct.unpack("<"+"I"*C.HISTORY_COUNT,bytes(em.mem_read(state+C.HISTORY,C.HISTORY_COUNT*4)))
        assert hist==((0xffffffff,)*(C.HISTORY_COUNT-8)+(250,)*8)
        assert any(r[1]==16+4*C.STRIP_HEIGHT*2 and r[3]==16+(4*C.STRIP_HEIGHT+25)*2 for r in drawn[-1])

def test_advanced_budget_and_geometry():
    args=(0x11000,0x12000,0x13000,0x14000,0x14004,0x14008,0x15000,16,16,2)
    a,_=C.blob(*args);b,_=C.blob(*args,mode="advanced")
    assert len(a)<len(b)<=8192
    assert len(C.initial_state(16,16,2))<len(C.initial_state(16,16,2,"advanced"))<=8192
    with pytest.raises(PatchError):C.blob(*args,mode="none")


def test_advanced_optional_measurements():
    from xbetune.overlay_checkout import clean
    s=C.initial_state(16,16,2,"advanced",fb_est=12)
    assert struct.unpack_from("<I",s,C.FB_EST)[0]==12
    assert struct.unpack_from("<I",s,C.CPU)[0]==0xffffffff
    v={"mode":"advanced","parent_sha256":"a"*64,"code_bytes":4096,"state_bytes":4096,"clear_calls_per_present":1,"tracked_allocation_sites":1,"framebuffer_estimate_mib":12}
    assert clean(v)==v
    assert clean({**v,"tracked_allocation_sites":2}) is None
    assert clean({**v,"mode":"basic"}) is None

@pytest.mark.parametrize("mode",["basic","advanced"])
def test_guest_heartbeat_connection_expiry_and_clock_fault(mode):
    u=pytest.importorskip("unicorn")
    from unicorn.x86_const import UC_X86_REG_EAX,UC_X86_REG_EDX,UC_X86_REG_ESP
    cave,target,clear,thunk,state=0x11000,0x14000,0x15000,0x16000,0x17000
    qpc,qpf,stats=0x1a000,0x1a100,0x1a200
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
    em.mem_map(0x10000,0x10000);em.mem_map(0x30000,0x10000)
    code,n=C.blob(cave,target,clear,thunk,thunk+4,thunk+8,state,16,16,2,mode=mode,heartbeat=True)
    initial=C.initial_state(16,16,2,mode,heartbeat=True)
    assert len(code)<=C.LIMITS[mode][0] and len(initial)<=C.LIMITS[mode][1]
    assert sum(i.size for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(code[:n],cave))==n
    em.mem_write(cave,code);em.mem_write(state,initial)
    em.mem_write(thunk,struct.pack("<III",qpc,qpf,stats))
    em.mem_write(qpc,b"\xc3");em.mem_write(qpf,b"\xc3")
    em.mem_write(stats,b"\xc2\x04\x00");em.mem_write(clear,b"\xc2\x18\x00")
    mailbox=state+C.heartbeat_offset(16,16,2,mode)
    assert mailbox%4==0
    tick=0;colors=[]
    def hook(machine,address,size,user):
        if address==qpf:
            machine.reg_write(UC_X86_REG_EAX,1000);machine.reg_write(UC_X86_REG_EDX,0)
        elif address==qpc:
            machine.reg_write(UC_X86_REG_EAX,tick&0xffffffff);machine.reg_write(UC_X86_REG_EDX,tick>>32)
        elif address==stats:
            machine.reg_write(UC_X86_REG_EAX,1)
        elif address==clear:
            sp=machine.reg_read(UC_X86_REG_ESP)
            count,ptr,flags,color,z,stencil=struct.unpack("<6I",bytes(machine.mem_read(sp+4,24)))
            assert (flags,z,stencil)==(C.COLOR_FLAGS,0,0)
            colors.append(color)
            if color!=C.COLOR:
                assert ptr==mailbox+32 and count==len(C.heartbeat_rects(16,16,2))
    em.hook_add(u.UC_HOOK_CODE,hook)
    sp=0x3f000
    for tick,seq,expected in [
        (100,0,C.HEARTBEAT_OFFLINE),
        (200,1,C.HEARTBEAT_CONNECTED),
        (3199,1,C.HEARTBEAT_CONNECTED),
        (3200,1,C.HEARTBEAT_OFFLINE),
        (3300,2,C.HEARTBEAT_CONNECTED),
        (3300,2,C.HEARTBEAT_OFFLINE),
        (3400,2,C.HEARTBEAT_OFFLINE),
        (3500,3,C.HEARTBEAT_CONNECTED),
        (2000,3,C.HEARTBEAT_OFFLINE),
        (2100,4,C.HEARTBEAT_CONNECTED),
        (2200,0,C.HEARTBEAT_OFFLINE),
    ]:
        em.mem_write(mailbox,struct.pack("<I",seq))
        em.reg_write(UC_X86_REG_ESP,sp)
        colors.clear()
        em.emu_start(cave,target,count=12000)
        assert colors==[C.COLOR,expected]
        assert em.reg_read(UC_X86_REG_ESP)==sp
        assert struct.unpack("<I",bytes(em.mem_read(mailbox+C.HB_STATUS,4)))[0]==int(expected==C.HEARTBEAT_CONNECTED)

@pytest.mark.parametrize("ready,enabled,expected",[(0,1,0),(1,1,0),(2,0,0),(2,1,1)])
def test_startup_ini_gate_blocks_only_drawing(ready,enabled,expected):
    u=pytest.importorskip("unicorn")
    from unicorn.x86_const import UC_X86_REG_ESP
    cave,target,clear,thunk,state,gate=0x11000,0x14000,0x15000,0x16000,0x17000,0x1f030
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000);em.mem_map(0x30000,0x10000)
    code,_=C.blob(cave,target,clear,thunk,thunk+4,thunk+8,state,16,16,2,observability=True,gate_va=gate)
    initial=bytearray(C.initial_state(16,16,2,observability=True));struct.pack_into("<I",initial,C.FREQ,0xffffffff)
    em.mem_write(cave,code);em.mem_write(state,bytes(initial));em.mem_write(clear,b"\xc2\x18\x00")
    em.mem_write(gate-48,struct.pack("<I",ready));em.mem_write(gate,struct.pack("<I",enabled));em.reg_write(UC_X86_REG_ESP,0x3f000)
    em.emu_start(cave,target,count=5000)
    off=C.observation_offset(16,16,2,"basic")
    assert struct.unpack("<III",bytes(em.mem_read(state+off,12)))==(1,expected,expected)
    assert struct.unpack("<I",bytes(em.mem_read(state+C.LOCK,4)))[0]==0
    assert em.reg_read(UC_X86_REG_ESP)==0x3f000

@pytest.mark.parametrize("mask",[0,1,2,3,63])
def test_metric_geometry_cache(mask):
    u=pytest.importorskip("unicorn")
    from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EAX,UC_X86_REG_EDX
    cave,target,clear,thunk,state,gate=0x11000,0x14000,0x15000,0x16000,0x17000,0x1f030
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000);em.mem_map(0x30000,0x10000)
    qpc,qpf,stats=0x1a000,0x1a100,0x1a200
    code,_=C.blob(cave,target,clear,thunk,thunk+4,thunk+8,state,16,16,2,observability=True,gate_va=gate,metrics_va=gate+4)
    em.mem_write(cave,code);em.mem_write(state,C.initial_state(16,16,2,observability=True))
    em.mem_write(thunk,struct.pack("<III",qpc,qpf,stats));em.mem_write(qpf,b"\xc3");em.mem_write(qpc,b"\xc3");em.mem_write(stats,b"\xc2\x04\x00");em.mem_write(clear,b"\xc2\x18\x00")
    em.mem_write(gate-48,struct.pack("<I",2));em.mem_write(gate,struct.pack("<II",1,mask));em.reg_write(UC_X86_REG_ESP,0x3f000)
    seen=[]
    def hook(m,a,n,user):
        if a==qpf:m.reg_write(UC_X86_REG_EAX,0);m.reg_write(UC_X86_REG_EDX,0)
        if a==clear:
            sp=m.reg_read(UC_X86_REG_ESP);count,ptr=struct.unpack("<II",bytes(m.mem_read(sp+4,8)))
            seen.extend(struct.iter_unpack("<4i",bytes(m.mem_read(ptr,count*16))))
    em.hook_add(u.UC_HOOK_CODE,hook);em.emu_start(cave,target,count=10000)
    groups=C.metric_labels(16,16,2,"basic");expected=[r for bit,rs in groups if not bit or mask&bit for r in rs]
    assert seen[:len(expected)]==expected
    assert len(seen)==len(expected)+sum(len(C.glyph_rects(10,*C.origin(16,16,2,row,col),2)) for row,bit in enumerate((1,2)) if mask&bit for col in range(3))


def test_live_mode_switching_without_restart():
    u=pytest.importorskip("unicorn")
    from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EAX,UC_X86_REG_EDX
    from xbetune.live_overlay import decode
    cave,target,clear,thunk,state=0x11000,0x14000,0x15000,0x16000,0x17000
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000);em.mem_map(0x30000,0x10000)
    qpc,qpf,stats=0x1a000,0x1a100,0x1a200
    code,_=C.blob(cave,target,clear,thunk,thunk+4,thunk+8,state,16,16,2,mode="advanced",observability=True,live_default=1)
    initial=C.initial_state(16,16,2,"advanced",observability=True,live_default=1)
    em.mem_write(cave,code);em.mem_write(state,initial);em.mem_write(thunk,struct.pack("<III",qpc,qpf,stats));em.mem_write(qpf,b"\xc3");em.mem_write(qpc,b"\xc3");em.mem_write(stats,b"\xc2\x04\x00");em.mem_write(clear,b"\xc2\x18\x00")
    seen=[]
    def hook(m,a,n,user):
        if a==qpf:m.reg_write(UC_X86_REG_EAX,0);m.reg_write(UC_X86_REG_EDX,0)
        if a==clear:
            sp=m.reg_read(UC_X86_REG_ESP);count,ptr=struct.unpack("<II",bytes(m.mem_read(sp+4,8)))
            seen.append(count)
    em.hook_add(u.UC_HOOK_CODE,hook)
    live=state+C.live_offset(16,16,2,"advanced")
    counts=[]
    for command,expected in ((None,1),(2,2),(0,0),(1,1),(2,2)):
        if command is not None:em.mem_write(live,struct.pack("<I",command))
        seen.clear();em.reg_write(UC_X86_REG_ESP,0x3f000);em.emu_start(cave,target,count=30000)
        v=decode(bytes(em.mem_read(live,12)));assert v["applied_mode"]==expected and v["status"]=="applied"
        assert em.reg_read(UC_X86_REG_ESP)==0x3f000
        assert bool(seen)==bool(expected);counts.append(seen[0] if seen else 0)
    assert counts[1]>counts[0]>0 and counts[2]==0 and counts[3]==counts[0]

@pytest.mark.parametrize("mode",["basic","advanced"])
@pytest.mark.parametrize("ram_available",[False,True])
def test_missing_clock_still_draws_and_never_claims_connected(mode,ram_available):
    u=pytest.importorskip("unicorn")
    from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EAX
    cave,target,clear,thunk,state,stats=0x11000,0x14000,0x15000,0x16000,0x17000,0x1a200
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
    em.mem_map(0x10000,0x10000);em.mem_map(0x30000,0x10000)
    code,n=C.blob(cave,target,clear,None,None,thunk if ram_available else None,state,16,16,2,mode=mode,heartbeat=True,observability=True)
    em.mem_write(cave,code);em.mem_write(state,C.initial_state(16,16,2,mode,heartbeat=True,observability=True))
    em.mem_write(thunk,struct.pack("<I",stats));em.mem_write(stats,b"\xc2\x04\x00");em.mem_write(clear,b"\xc2\x18\x00")
    mailbox=state+C.heartbeat_offset(16,16,2,mode)
    em.mem_write(mailbox,struct.pack("<I",1))
    colors=[];samples=[]
    def hook(m,a,n,user):
        sp=m.reg_read(UC_X86_REG_ESP)
        if a==stats:
            samples.append(a)
            ptr=struct.unpack("<I",bytes(m.mem_read(sp+4,4)))[0]
            m.mem_write(ptr,struct.pack("<9I",36,16384,2048,0,0,0,0,0,0))
            m.reg_write(UC_X86_REG_EAX,0)
        elif a==clear:
            colors.append(struct.unpack("<I",bytes(m.mem_read(sp+16,4)))[0])
    em.hook_add(u.UC_HOOK_CODE,hook)
    for _ in range(2):
        em.reg_write(UC_X86_REG_ESP,0x3f000)
        em.emu_start(cave,target,count=30000)
        assert em.reg_read(UC_X86_REG_ESP)==0x3f000
    assert colors==[C.COLOR,C.HEARTBEAT_OFFLINE]*2
    assert len(samples)==int(ram_available)
    assert struct.unpack("<II",bytes(em.mem_read(state+C.FPS,8)))==(0xffffffff,8 if ram_available else 0xffffffff)
    assert struct.unpack("<I",bytes(em.mem_read(mailbox+C.HB_STATUS,4)))[0]==0

def test_missing_ram_with_clock_emits_no_null_indirect_call():
    cave=0x11000
    code,n=C.blob(cave,0x14000,0x15000,0x16000,0x16004,None,0x17000,16,16,2)
    ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code[:n],cave))
    assert sum(i.size for i in ins)==n
    assert not any(i.mnemonic=="call" and i.op_str=="dword ptr [0]" for i in ins)

@pytest.mark.parametrize("live",[0,1,2])
@pytest.mark.parametrize("heartbeat",[False,True])
@pytest.mark.parametrize("allocator",[False,True])
@pytest.mark.parametrize("preserve_fp",[False,True])
def test_full_advanced_overlay_budget_matrix(live,heartbeat,allocator,preserve_fp):
    code,n=C.blob(0x11000,0x18000,0x19000,0x1a000,0x1a004,0x1a008,0x20000,16,16,2,
        mode="advanced",observability=True,live_default=live,heartbeat=heartbeat,observe_alloc=allocator,preserve_fp=preserve_fp)
    state=C.initial_state(16,16,2,"advanced",heartbeat=heartbeat,observability=True,live_default=live)
    layout=C.check_budget("advanced",len(code)+(128 if allocator else 0),len(state))
    assert layout["capacity_bytes"]==32768 and layout["code_bytes"]+layout["data_bytes"]==32768
    assert len(code)<=layout["code_bytes"] and len(state)<=layout["data_bytes"]
    assert sum(i.size for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(code[:n],0x11000))==n

def test_budget_failure_reports_actual_sizes():
    with pytest.raises(PatchError,match="code 13000/12288 bytes, state 100/12288 bytes"):
        C.check_budget("advanced",13000,100)

def test_guarded_live_overlay_never_draws_during_startup():
    u=pytest.importorskip("unicorn")
    from unicorn.x86_const import UC_X86_REG_ESP
    cave,target,clear,state=0x11000,0x14000,0x15000,0x17000
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000);em.mem_map(0x30000,0x10000)
    code,_=C.blob(cave,target,clear,None,None,None,state,16,16,2,mode="advanced",heartbeat=True,observability=True,live_default=2,draw_after=4)
    em.mem_write(cave,code);em.mem_write(state,C.initial_state(16,16,2,"advanced",heartbeat=True,observability=True,live_default=2));em.mem_write(clear,b"\xc2\x18\x00")
    seen=[]
    em.hook_add(u.UC_HOOK_CODE,lambda m,a,n,user:seen.append(a) if a==clear else None)
    for i in range(4):
        seen.clear();em.reg_write(UC_X86_REG_ESP,0x3f000);em.emu_start(cave,target,count=30000)
        assert len(seen)==(2 if i==3 else 0)
    live=state+C.live_offset(16,16,2,"advanced",True)
    em.mem_write(live,struct.pack("<I",0))
    seen.clear();em.reg_write(UC_X86_REG_ESP,0x3f000);em.emu_start(cave,target,count=30000)
    assert not seen
