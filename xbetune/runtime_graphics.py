"""Experimental runtime tools using public Xbox kernel ABI documentation.

No game-specific offsets. Manual verification of hook site and unused storage
is mandatory. The original CALL target and caller stack are preserved.
"""
from __future__ import annotations
import hashlib
import math
import struct
from .adaptive_graphics import _space, _rel32
from .patch import Recipe, PatchSession, PatchError
from .xbe import Xbe

def u32(n):
    return struct.pack("<I", n)

class Code:
    def __init__(self, va):
        self.va=va
        self.data=bytearray()
        self.labels={}
        self.fix=[]
    def emit(self, b):
        self.data.extend(b)
    def label(self, name):
        self.labels[name]=len(self.data)
    def jump(self, opcode, label):
        self.emit(opcode)
        self.fix.append((len(self.data),label))
        self.emit(bytes(4))
    def finish(self):
        for off,label in self.fix:
            struct.pack_into("<i",self.data,off,self.labels[label]-off-4)
        return bytes(self.data)

def memory_stub(cave, target, thunk, storage, mode=None):
    """Save GPRs/flags, query 36-byte MM_STATISTICS, log pages.
    mode=(width,height,back_buffers,min_total_pages,min_available_pages)
    modifies the verified first argument's present-parameter structure only
    when both thresholds are met. Otherwise leaves original parameters alone.
    """
    c=Code(cave)
    c.emit(b"\x9c\x60\x83\xec\x24")  # pushfd; pushad; sub esp,36
    c.emit(b"\xc7\x04\x24"+u32(36))
    c.emit(b"\x8d\x04\x24\x50\xff\x15"+u32(thunk))
    c.emit(b"\x85\xc0")
    c.jump(b"\x0f\x85","done")  # exact STATUS_SUCCESS only
    c.emit(b"\x8b\x44\x24\x04\xa3"+u32(storage))
    c.emit(b"\x8b\x44\x24\x08\xa3"+u32(storage+4))
    c.emit(b"\x3b\x05"+u32(storage+8))
    c.jump(b"\x0f\x83","min_done")
    c.emit(b"\xa3"+u32(storage+8))
    c.label("min_done")
    if mode:
        w,h,b,total,free=mode
        if (w,h) not in ((1280,720),(640,480)) or b not in (1,2) or not (0<free<=total<=65536):
            raise PatchError("Invalid adaptive mode thresholds")
        c.emit(b"\x81\x7c\x24\x04"+u32(total))
        c.jump(b"\x0f\x82","done")
        c.emit(b"\x3d"+u32(free))
        c.jump(b"\x0f\x82","done")
        c.emit(b"\x8b\x4c\x24\x4c\x85\xc9")  # original first stack argument
        c.jump(b"\x0f\x84","done")
        # Restrict upgrade to an original 640x480 parameter block.
        for disp,value in ((0,640),(4,480)):
            c.emit(b"\x81\x79"+bytes([disp])+u32(value))
            c.jump(b"\x0f\x85","done")
        for disp,value in ((0,w),(4,h),(12,b)):
            c.emit(b"\xc7\x41"+bytes([disp])+u32(value))
    c.label("done")
    c.emit(b"\x83\xc4\x24\x61\x9d")
    c.emit(b"\xe9"+_rel32(cave+len(c.data),target))
    return c.finish()

def memory_recipes(xbe, analysis, call_va, cave_va, storage, mode=None):
    slots=[va for va,ordinal in xbe.kernel_imports.items() if ordinal==181]
    if len(slots)!=1:
        raise PatchError("Requires exactly one existing MmQueryStatistics import (ordinal 181)")
    old=_space(xbe,call_va,5,executable=True)
    if old[0]!=0xe8 or not any(a==call_va and sz==5 and mn=="call" for a,sz,mn,_ in analysis.disasm_function(call_va)):
        raise PatchError("Select a decoded five-byte direct CALL")
    target=call_va+5+struct.unpack_from("<i",old,1)[0]
    _space(xbe,target,1,executable=True)
    if storage%4:
        raise PatchError("Telemetry storage must be four-byte aligned")
    stub=memory_stub(cave_va,target,slots[0],storage,mode)
    pad=_space(xbe,cave_va,len(stub),executable=True)
    zero=_space(xbe,storage,12,writable=True)
    if pad[0] not in (0,0x90,0xcc) or pad!=bytes([pad[0]])*len(pad) or zero!=bytes(12):
        raise PatchError("Requires unused uniform executable padding and 12 zero bytes in writable storage")
    spans=[(call_va,5),(cave_va,len(stub)),(storage,12)]
    for i,(a,n) in enumerate(spans):
        for b,m in spans[i+1:]:
            if a<b+m and b<a+n:
                raise PatchError("Hook and storage spans overlap")
    for va,n in spans[1:]:
        if va<=target<va+n or any(va<f.va+f.size and f.va<va+n for f in analysis.funcs.values()):
            raise PatchError("Storage overlaps executable function")
        if (any(va<=ref<va+n for ref in analysis.xrefs) or any(va<=ref<va+n for ref in getattr(analysis,"branch_destinations",()))
                or any(va<slot+4 and slot<va+n for slot in xbe.kernel_imports) or va<=xbe.entry_point<va+n):
            raise PatchError("Storage has a cross-reference or overlaps a kernel import")
    key=f"memory-{call_va:x}"
    data=Recipe(key+"-data","Initialize memory watermark",storage,zero,bytes(8)+u32(0xffffffff),category="diagnostics")
    code=Recipe(key+"-code","Query physical memory and optional mode policy",cave_va,pad,stub,category="diagnostics",depends_on=[data.id])
    hook=Recipe(key+"-hook","Redirect verified direct call",call_va,old,b"\xe8"+_rel32(call_va,cave_va),category="diagnostics",depends_on=[code.id])
    return [data,code,hook]

def section_digest(raw):
    return hashlib.sha1(u32(len(raw))+raw).digest()

def digest_recipes(original, changed):
    """Repair changed sections' length-prefixed SHA1. Header RSA signature remains invalid."""
    result=[]
    for s in original.sections:
        if not s.raw_size:
            continue
        a,b=s.raw_addr,s.raw_addr+s.raw_size
        if a<original.size_of_headers or b>len(original.data) or b>len(changed.data):
            raise PatchError("Invalid file-backed section extent")
        if original.data[a:b]==changed.data[a:b]:
            continue
        off=s.header_off+36
        if off+20>original.size_of_headers:
            raise PatchError("Section digest is outside image headers")
        result.append(Recipe(f"digest-{s.index}","Refresh section SHA1",original.base+off,
                             bytes(original.data[off:off+20]),section_digest(bytes(changed.data[a:b])),
                             category="section integrity"))
    return result

def checked_session(xbe, recipes):
    session=PatchSession(Xbe(bytes(xbe.data)))
    session.apply(recipes)
    digests=digest_recipes(xbe,session.xbe)
    session.apply(digests)
    return session

def expand_tail(xbe, section_index, extra):
    """Conservative growth only: final raw AND virtual section, no file overlay,
    no shared boundary pages. Materialize zero-fill first; extend image if needed.
    Returns a new Xbe and the VA of newly backed storage. No original mutation.
    """
    if not 1<=extra<=65536:
        raise PatchError("Expansion must be between 1 and 65536 bytes")
    if not 0<=section_index<len(xbe.sections):
        raise PatchError("Invalid section index")
    s=xbe.sections[section_index]
    if not s.flags&2 or s.flags&0x38 or s.raw_size>s.vsize:
        raise PatchError("Requires a preloaded non-inserted section without readonly boundary flags")
    if s.raw_addr+s.raw_size!=len(xbe.data) or s.raw_addr<xbe.size_of_headers:
        raise PatchError("Section must end exactly at EOF; trailing overlays are not moved")
    if any(t.index!=s.index and (t.vaddr+t.vsize>s.vaddr or t.raw_addr+t.raw_size>s.raw_addr) for t in xbe.sections):
        raise PatchError("Section must be last in both address spaces with no overlap")
    if s.vaddr%4096 or s.raw_addr%4096:
        raise PatchError("Section start must be page aligned")
    start=(max(s.vsize,s.raw_size)+15)&~15
    newsize=start+extra
    if newsize-s.raw_size>4*1024*1024 or s.vaddr+newsize>0x7fffffff:
        raise PatchError("Expansion is too large")
    data=bytearray(xbe.data)
    data.extend(bytes(newsize-s.raw_size))
    struct.pack_into("<I",data,s.header_off+8,newsize)
    struct.pack_into("<I",data,s.header_off+16,newsize)
    size=max(xbe.size_of_image,((s.vaddr-xbe.base+newsize+4095)//4096)*4096)
    struct.pack_into("<I",data,0x10c,size)
    data[s.header_off+36:s.header_off+56]=section_digest(bytes(data[s.raw_addr:s.raw_addr+newsize]))
    return Xbe(data),s.vaddr+start

def scalar_recipe(xbe, analysis, va, expected, replacement, kind, fmt):
    """Expert-reviewed scalar edits for pools, FMV allocations, timing and GPU settings.
    Caller supplies the exact site and expected value. No automatic semantic inference.
    """
    if kind not in ("allocator","FMV","timing","GPU","render scaling"):
        raise PatchError("Unknown scalar category")
    if fmt=="float32":
        if not math.isfinite(float(expected)) or not math.isfinite(float(replacement)):
            raise PatchError("Float must be finite")
        old,new=struct.pack("<f",float(expected)),struct.pack("<f",float(replacement))
    elif fmt=="uint32":
        old,new=u32(int(expected)),u32(int(replacement))
    else:
        raise PatchError("Unsupported scalar format")
    if old==new or _space(xbe,va,4)!=old:
        raise PatchError("Expected bytes do not match or no change requested")
    s=xbe.section_of_va(va)
    if s.executable:
        # Require Capstone to identify the exact 4-byte immediate, not an opcode or displacement.
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
        md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
        valid=False
        for a,n,mn,ops in analysis.disasm_function(va):
            if a<=va and va+4<=a+n:
                ins=next(md.disasm(xbe.read_va(a,n),a),None)
                valid=bool(ins and ins.imm_size==4 and a+ins.imm_offset==va and ins.mnemonic not in ("call","jmp") and not ins.mnemonic.startswith("j"))
                break
        if not valid:
            raise PatchError("Executable edit is not a decoded non-branch 32-bit immediate")
    return Recipe(f"expert-{kind}-{va:x}",f"Reviewed {kind} scalar",va,old,new,category=kind)
