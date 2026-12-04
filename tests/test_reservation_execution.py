"""Execute generated ordering code with simulated stdcall allocator results.

This is a CPU-level regression test, not Xbox kernel or game emulation.
Unicorn is installed in Linux CI only, never required by the application.
"""
import struct
import pytest
u=pytest.importorskip("unicorn")
from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,
    UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EFLAGS)
from xbetune import allocation_reorder as O,reservation_probe as P

CAVE=0x11000
END=0x12000
THUNK=0x13000
KERNEL=0x14000
A=0x15000
B=A+4
GAP=A+8
COUNTERS=A+0x100
SP=0x3f000
REGS=(UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,
      UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI)
ENTRY=(0x11111111,0x22222222,0x33333333,0x44444444,0x55555555,0x66666666,0x77777777)
FLAGMASK=0x8d5
ENTRY_FLAGS=0x203
M=1048576

def block(size,slot,ordinal):
    args=b"" if ordinal==165 else b"\x6a\x04\x6a\x00\x6a\xff\x6a\x00"
    return args+b"\x68"+struct.pack("<I",size)+b"\xff\x15"+struct.pack("<I",THUNK)+b"\xa3"+struct.pack("<I",slot)

@pytest.mark.parametrize("ordinal,gap",[(165,False),(165,True),(166,False)])
@pytest.mark.parametrize("measured",[False,True])
@pytest.mark.parametrize("responses,requests,classification",[
    ((0x210000,0x220000),(4*M,2*M),"reserved_both"),
    ((0x210000,0),(4*M,2*M),"failure_shifted_to_earlier"),
    ((0,0x220000,0x230000),(4*M,2*M,4*M),"fallback_both"),
    ((0,0x220000,0),(4*M,2*M,4*M),"fallback_allocation_failed"),
    ((0,0,0x230000),(4*M,2*M,4*M),"fallback_allocation_failed"),
])
def test_execute_guarded_reservation(ordinal,gap,measured,responses,requests,classification):
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
    em.mem_map(0x10000,0x10000);em.mem_map(0x30000,0x10000)
    a=block(2*M,A,ordinal);b=block(4*M,B,ordinal)
    init=b"\xc7\x05"+struct.pack("<II",GAP,0x1234) if gap else b""
    blob=O.guarded_blob(CAVE,END,a,b,init,storage=COUNTERS if measured else None)
    em.mem_write(CAVE,blob)
    em.mem_write(THUNK,struct.pack("<I",KERNEL))
    n=1 if ordinal==165 else 5
    em.mem_write(KERNEL,b"\xc2"+struct.pack("<H",4*n))
    for reg,val in zip(REGS,ENTRY):em.reg_write(reg,val)
    em.reg_write(UC_X86_REG_ESP,SP);em.reg_write(UC_X86_REG_EFLAGS,ENTRY_FLAGS)
    observed=[];published=[];returned=[]
    def fake_kernel(machine,address,size,data):
        if address!=KERNEL:return
        i=len(observed)
        assert i<len(responses)
        esp=machine.reg_read(UC_X86_REG_ESP)
        args=struct.unpack("<"+"I"*n,bytes(machine.mem_read(esp+4,4*n)))
        if ordinal==166:assert args[1:]==(0,0xffffffff,0,4)
        regs=tuple(machine.reg_read(r) for r in REGS)
        flags=machine.reg_read(UC_X86_REG_EFLAGS)
        observed.append(args[0])
        if i<=1:
            assert regs==ENTRY and flags&FLAGMASK==ENTRY_FLAGS&FLAGMASK
        else:
            prev,prev_flags=returned[-1]
            assert regs==prev and flags&FLAGMASK==prev_flags&FLAGMASK
        values=(responses[i],0xabc00000+i,0xdef00000+i,*ENTRY[3:])
        flags=0x202|(0x40 if i%2 else 0x81)
        for reg,val in zip(REGS,values):machine.reg_write(reg,val)
        machine.reg_write(UC_X86_REG_EFLAGS,flags)
        returned.append((values,flags))
    def on_write(machine,access,address,size,value,data):
        if address in (A,B,GAP):published.append((address,value))
    em.hook_add(u.UC_HOOK_CODE,fake_kernel,begin=KERNEL,end=KERNEL)
    em.hook_add(u.UC_HOOK_MEM_WRITE,on_write)
    em.emu_start(CAVE,END,count=2000)
    assert tuple(observed)==requests
    expected=[(A,responses[1])]+([(GAP,0x1234)] if gap else [])+[(B,responses[0] if responses[0] else responses[-1])]
    assert published==expected
    assert em.reg_read(UC_X86_REG_ESP)==SP
    final,flags=returned[0 if responses[0] else -1]
    assert tuple(em.reg_read(r) for r in REGS)==final
    assert em.reg_read(UC_X86_REG_EFLAGS)&FLAGMASK==flags&FLAGMASK
    if measured:
        s=P.capture(lambda va,n:bytes(em.mem_read(va,n)),COUNTERS)
        assert s["classification"]==classification and s["complete"]
        assert s["entered"]==1
        assert s["completed_reserved"]==int(bool(responses[0]))
        assert s["completed_fallback"]==int(not responses[0])
    else:assert bytes(em.mem_read(COUNTERS,P.SAMPLE_BYTES))==bytes(P.SAMPLE_BYTES)


@pytest.mark.parametrize("ordinal,gap",[(165,False),(165,True),(166,False)])
@pytest.mark.parametrize("measured",[False,True])
@pytest.mark.parametrize("responses,released,classification",[
    ((0x210000,0x220000),False,"reserved_both"),
    ((0x210000,0,0x220000,0x230000),True,"recovery_both"),
    ((0x210000,0,0x220000,0),True,"recovery_fallback_failed"),
    ((0x210000,0,0,0x230000),True,"recovery_fallback_failed"),
    ((0,0x220000,0x230000),False,"fallback_both"),
])
def test_execute_starvation_recovery(ordinal,gap,measured,responses,released,classification):
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
    em.mem_map(0x10000,0x10000);em.mem_map(0x30000,0x10000)
    release_slot=THUNK+4;free=KERNEL+0x100
    a=block(2*M,A,ordinal);b=block(4*M,B,ordinal)
    init=b"\xc7\x05"+struct.pack("<II",GAP,0x1234) if gap else b""
    blob=O.guarded_blob(CAVE,END,a,b,init,storage=COUNTERS if measured else None,release_slot=release_slot)
    em.mem_write(CAVE,blob);em.mem_write(THUNK,struct.pack("<II",KERNEL,free))
    n=1 if ordinal==165 else 5
    em.mem_write(KERNEL,b"\xc2"+struct.pack("<H",4*n));em.mem_write(free,b"\xc2\x04\x00")
    for reg,val in zip(REGS,ENTRY):em.reg_write(reg,val)
    em.reg_write(UC_X86_REG_ESP,SP);em.reg_write(UC_X86_REG_EFLAGS,ENTRY_FLAGS)
    requests=[];releases=[];published=[];returned=[];sequence=[]
    def hook(machine,address,size,data):
        esp=machine.reg_read(UC_X86_REG_ESP)
        if address==free:
            ptr=struct.unpack("<I",bytes(machine.mem_read(esp+4,4)))[0]
            releases.append(ptr);sequence.append("free")
            assert ptr==responses[0] and ptr and not published
            for reg in REGS[:3]:machine.reg_write(reg,0xdeadbeef)
            machine.reg_write(UC_X86_REG_EFLAGS,0x242)
            return
        if address!=KERNEL:return
        i=len(requests);assert i<len(responses)
        args=struct.unpack("<"+"I"*n,bytes(machine.mem_read(esp+4,4*n)))
        if ordinal==166:assert args[1:]==(0,0xffffffff,0,4)
        requests.append(args[0]);sequence.append(args[0])
        regs=tuple(machine.reg_read(r) for r in REGS)
        flags=machine.reg_read(UC_X86_REG_EFLAGS)
        if i<=1 or released and i==2:assert regs==ENTRY and flags&FLAGMASK==ENTRY_FLAGS&FLAGMASK
        else:assert regs==returned[-1][0] and flags&FLAGMASK==returned[-1][1]&FLAGMASK
        values=(responses[i],0xabc00000+i,0xdef00000+i,*ENTRY[3:])
        flags=0x202|(0x40 if i%2 else 0x81)
        for reg,val in zip(REGS,values):machine.reg_write(reg,val)
        machine.reg_write(UC_X86_REG_EFLAGS,flags);returned.append((values,flags))
    def on_write(machine,access,address,size,value,data):
        if address in (A,B,GAP):published.append((address,value))
    em.hook_add(u.UC_HOOK_CODE,hook,begin=KERNEL,end=free)
    em.hook_add(u.UC_HOOK_MEM_WRITE,on_write)
    em.emu_start(CAVE,END,count=4000)
    assert sequence==([4*M,2*M,"free",2*M,4*M] if released else [4*M,2*M] if responses[0] else [4*M,2*M,4*M])
    assert releases==([responses[0]] if released else [])
    keep=responses[0] and not released
    av=responses[1] if keep or not released else responses[2];bv=responses[0] if keep else responses[-1]
    assert published==[(A,av)]+([(GAP,0x1234)] if gap else [])+[(B,bv)]
    assert em.reg_read(UC_X86_REG_ESP)==SP
    final,flags=returned[0 if keep else -1]
    assert tuple(em.reg_read(r) for r in REGS)==final
    assert em.reg_read(UC_X86_REG_EFLAGS)&FLAGMASK==flags&FLAGMASK
    if measured:
        s=P.capture(lambda va,n:bytes(em.mem_read(va,n)),COUNTERS,recovery=True)
        assert s["classification"]==classification and s["complete"]
        assert s["release_attempted"]==s["release_returned"]==int(released)
    else:assert bytes(em.mem_read(COUNTERS,P.sample_bytes(True)))==bytes(P.sample_bytes(True))
