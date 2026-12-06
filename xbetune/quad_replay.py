"""Bounded CPU-only replay for reviewed stack-built screen quads.

Use exact file-backed instruction bytes and explicit register/stack seeds.
This is a deliberately small subset of i386, not an x86 or GPU emulator.
Fail on unknown reads, indirect transfers, unsupported opcodes, loops or
out-of-range stack accesses. No automatic patch permission.
"""
import math,struct
MAX_STEPS=512
STACK_LIMIT=4096
SP=0x10000
REGISTERS=("eax","ecx","edx","ebx","esp","ebp","esi","edi")
def u32(b,o=0):return struct.unpack_from("<I",b,o)[0]
def fp(b):return struct.unpack("<f",struct.pack("<I",b))[0]

def replay(read,start,draw_call,*,stack_words,registers=None):
    """Reader returns exact bytes of independently reviewed code extents.
    Stack keys are aligned byte displacements from initial ESP. The result
    describes a four-vertex DrawVerticesUP-style call with 24 or 28-byte
    records, not a proof of API identity or active target.
    """
    if not all(type(v)==int and 0<v<=0xffffffff for v in (start,draw_call)):raise ValueError("Invalid code extent")
    if not isinstance(stack_words,dict) or len(stack_words)>256:raise ValueError("Invalid stack seeds")
    if registers is None:registers={}
    if not isinstance(registers,dict) or set(registers)-set(REGISTERS) or "esp" in registers:raise ValueError("Invalid register seeds")
    def word(v):
        if type(v)!=int or not 0<=v<=0xffffffff:raise ValueError("Invalid DWORD")
        return v
    regs=[word(registers[k]) if k in registers else None for k in REGISTERS]
    regs[4]=SP
    mem={}
    def addr(a):
        if type(a)!=int or a%4 or not SP-STACK_LIMIT<=a<=SP+STACK_LIMIT-4:raise ValueError("Stack access outside model")
        return a
    for k,v in stack_words.items():
        if type(k)!=int:raise ValueError("Invalid stack seed offset")
        mem[addr(SP+k)]=word(v)
    def get(a):
        a=addr(a)
        if a not in mem:raise ValueError("Unknown stack word")
        return mem[a]
    def reg(i):
        if regs[i] is None:raise ValueError("Unknown register")
        return regs[i]
    def push(v):
        regs[4]=addr(reg(4)-4);mem[regs[4]]=word(v)
    def code(pc,n):
        b=read(pc,n)
        if not isinstance(b,(bytes,bytearray)) or len(b)!=n:raise ValueError("Unreadable instruction")
        return b
    pc=start;visited=set()
    for _ in range(MAX_STEPS):
        if pc==draw_call:
            if code(pc,1)!=b"\xe8":raise ValueError("Expected direct draw call")
            sp=reg(4);primitive,count,ptr,stride=(get(sp+i*4) for i in range(4))
            if primitive!=6 or count!=4 or stride not in (24,28):raise ValueError("Unsupported draw geometry")
            rows=[[get(ptr+i*stride+j*4) for j in range(stride//4)] for i in range(count)]
            xy=[[fp(v[0]),fp(v[1])] for v in rows]
            if any(not math.isfinite(v) or abs(v)>8192 for p in xy for v in p):raise ValueError("Invalid geometry")
            return {"primitive":primitive,"count":count,"stride":stride,"xy":xy,"words":rows,
                    "instruction_count":len(visited),"patch_eligible":False}
        if not 0<pc<=0xffffffff or pc in visited:raise ValueError("Loop or invalid control transfer")
        visited.add(pc);op=code(pc,1)[0]
        if op==0xe9:
            pc+=5+struct.unpack_from("<i",code(pc,5),1)[0];continue
        if 0xb8<=op<=0xbf:
            if op==0xbc:raise ValueError("Unsupported ESP modification")
            regs[op-0xb8]=u32(code(pc,5),1);n=5
        elif op==0x6a:
            push(struct.unpack_from("<b",code(pc,2),1)[0]&0xffffffff);n=2
        elif 0x50<=op<=0x57:push(reg(op-0x50));n=1
        elif op in (0x8b,0x89,0x8d,0xc7):
            prefix=code(pc,3);mod=prefix[1]>>6;i=(prefix[1]>>3)&7
            if prefix[1]&7!=4 or prefix[2]!=0x24 or mod not in (1,2):raise ValueError("Unsupported memory operand")
            n=4 if mod==1 else 7
            d=struct.unpack_from("<b" if mod==1 else "<i",code(pc,n),3)[0]
            a=addr(reg(4)+d)
            if op in (0x8b,0x8d) and i==4:raise ValueError("Unsupported ESP modification")
            if op==0x8b:regs[i]=get(a)
            elif op==0x89:mem[a]=reg(i)
            elif op==0x8d:regs[i]=a
            else:
                if i!=0:raise ValueError("Unsupported immediate store")
                mem[a]=u32(code(pc,n+4),n);n+=4
        else:raise ValueError("Unsupported instruction")
        pc+=n
    raise ValueError("Replay instruction budget exhausted")

def coverage(before,after,target):
    """Explicit strip order TL, TR, BL, BR, positive full-canvas extent.
    Preserve non-XY fields exactly; no runtime or sampling claim.
    """
    if len(target)!=2 or any(type(v)!=int or not 1<=v<=8192 for v in target):raise ValueError("Invalid target canvas")
    if any(v.get("count")!=4 or v.get("primitive")!=6 or v.get("stride") not in (24,28)
           or len(v.get("words",[]))!=4 or len(v.get("xy",[]))!=4 for v in (before,after)):raise ValueError("Invalid replay result")
    for v in (before,after):
        if any(len(row)!=v["stride"]//4 for row in v["words"]):raise ValueError("Invalid vertex record")
        if v["xy"]!=[[fp(row[0]),fp(row[1])] for row in v["words"]]:raise ValueError("Inconsistent replay geometry")
    w,h=target;expected=[[0,0],[w,0],[0,h],[w,h]]
    stale=[i for i,p in enumerate(after["xy"]) if p!=expected[i]]
    unchanged=before["stride"]==after["stride"] and all(a[2:]==b[2:] for a,b in zip(before["words"],after["words"]))
    return {"expected_xy":expected,"actual_xy":after["xy"],"incomplete_corner_indices":stale,
            "full_canvas_geometry":not stale,"non_xy_preserved":unchanged,
            "cpu_geometry_check_passed":not stale and unchanged,"runtime_verified":False,"patch_eligible":False}
