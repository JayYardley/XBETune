"""Research-only INI diagnostic payload injector.

Requires a locally compiled, trusted runtime source and explicit reviewed
initialization CALL and executable cave. Extends only a safe final writable
section or uses explicitly reserved fixture storage. Never selected automatically for a retail game yet.
"""
import hashlib,json,shutil,struct,subprocess,tempfile
from pathlib import Path
from . import runtime_io as I,runtime_config as R,patch_config as C
from .runtime_graphics import Code,checked_session,expand_tail,u32
from .adaptive_graphics import _space,_rel32
from .patch import Recipe,PatchError
from .xbe import Xbe

SCRATCH=R.CURRENT_READER_BYTES+1
PATH_CAPACITY=2049
PATCH_ID="diagnostic-config"

def compile_payload(base,source=None):
    """Link trusted repository C source at its actual candidate address."""
    if not 0x10000<=base<0x7fff0000:raise PatchError("Invalid runtime link address")
    source=Path(source) if source else Path(__file__).resolve().parents[1]/"runtime"/"ini_reader.c"
    tools={k:shutil.which(k) for k in ("gcc","ld","objcopy","nm")}
    if not all(tools.values()) or not source.is_file():raise PatchError("Linux i386 compiler and trusted runtime source required")
    with tempfile.TemporaryDirectory(prefix="xbt-link-") as t:
        root=Path(t);obj=root/"reader.o";elf=root/"reader.elf";raw=root/"reader.bin";script=root/"reader.ld"
        script.write_text(f"ENTRY(xbt_load_enabled)\nSECTIONS {{ . = 0x{base:x}; .text : {{ *(.text*) }} .rodata : {{ *(.rodata*) }} /DISCARD/ : {{ *(.comment) *(.note*) *(.eh_frame*) }} }}\n",encoding="ascii")
        def run(args):
            try:return subprocess.check_output(args,stderr=subprocess.STDOUT,timeout=30,text=True)
            except (OSError,subprocess.SubprocessError) as exc:raise PatchError("Runtime payload compilation/linking failed: "+str(exc)) from exc
        run([tools["gcc"],"-m32","-ffreestanding","-fno-stack-protector","-fno-pic","-fno-pie","-fno-asynchronous-unwind-tables","-fno-unwind-tables","-Os","-Wall","-Wextra","-Werror","-c",str(source),"-o",str(obj)])
        run([tools["ld"],"-m","elf_i386","-T",str(script),"-o",str(elf),str(obj)])
        run([tools["objcopy"],"-O","binary",str(elf),str(raw)])
        symbols=[int(x.split()[0],16) for x in run([tools["nm"],"-n",str(elf)]).splitlines() if len(x.split())==3 and x.split()[2]=="xbt_load_enabled"]
        code=raw.read_bytes()
        if len(symbols)!=1 or not 0<len(code)<=16384 or not base<=symbols[0]<base+len(code):raise PatchError("Invalid linked runtime payload")
        return code,symbols[0]

def trampoline(va,target,entry,slots,storage,blob_va,blob_len,path_va,scratch_va):
    c=Code(va)
    # preserve flags, all GPRs and x87/MMX/SSE state; align FXSAVE area.
    c.emit(b"\x9c\x60\x31\xc0\xb9\x01\x00\x00\x00")
    c.emit(b"\xf0\x0f\xb1\x0d"+u32(storage)) # cmpxchg state,1
    c.jump(b"\x0f\x85","done")
    c.emit(b"\x89\xe5\x83\xe4\xf0\x81\xec\x00\x02\x00\x00\x0f\xae\x04\x24")
    # struct xbt_kernel on stack: image/open/read/close/irql, each
    # pointer read from its resolved kernel thunk, not a fixed VA.
    for k in ("irql","close","read","open","image"):c.emit(b"\xff\x35"+u32(slots[k]))
    c.emit(b"\x89\xe3\xfc")
    for v in (storage+4,SCRATCH,scratch_va,PATH_CAPACITY,path_va,blob_len,blob_va):
        c.emit(b"\x68"+u32(v))
    c.emit(b"\x53")
    c.emit(b"\xe8"+_rel32(va+len(c.data),entry))
    c.emit(b"\x83\xc4\x34\xa3"+u32(storage+8))
    c.emit(b"\xc7\x05"+u32(storage)+u32(2))
    c.emit(b"\x0f\xae\x0c\x24\x89\xec") # fxrstor; restore stack
    c.label("done")
    c.emit(b"\x61\x9d")
    c.emit(b"\xe9"+_rel32(va+len(c.data),target))
    return c.finish()

def build(xbe,analysis,*,path,ini_name,call_va,cave_va,reviewed=False,source=None,extend_kernel=False,data_header=None,data_va=None):
    if not reviewed:raise PatchError("Explicit review of passive initialization and unused code cave required")
    if xbe.build_type not in ("retail","debug"):raise PatchError("Unsupported XBE build type")
    info=I.inspect(xbe,path,ini_name,PATCH_ID)
    original=xbe
    if not info["existing_imports_eligible"] and extend_kernel:
        from .runtime_structure import extend_imports
        xbe=extend_imports(xbe,analysis,I.REQUIRED.values(),reviewed=reviewed)
        current=I.inspect(xbe,path,ini_name,PATCH_ID)
        info={**current,"descriptor":info["descriptor"]}
    if not info["existing_imports_eligible"]:raise PatchError("; ".join(info["missing_or_ambiguous"]))
    old=_space(xbe,call_va,5,executable=True)
    if old[0]!=0xe8 or not any(a==call_va and n==5 and mn=="call" for a,n,mn,_ in analysis.disasm_function(call_va)):
        raise PatchError("Requires decoded direct initialization CALL")
    target=call_va+5+struct.unpack_from("<i",old,1)[0]
    _space(xbe,target,1,executable=True)
    blob=R.encode(info["descriptor"])
    last=max(xbe.sections,key=lambda s:s.vaddr)
    size=(12+len(blob)+15)&~15
    if data_va is not None:
        if data_header is not None or data_va%16:raise PatchError("Invalid reserved data storage")
        required=size+PATH_CAPACITY+SCRATCH
        data_section=xbe.section_of_va(data_va)
        if data_section is None or data_section.executable or not data_section.flags&2 or _space(xbe,data_va,required,writable=True)!=bytes(required):
            raise PatchError("Requires explicitly reviewed zero-filled preloaded writable data storage")
        if any(data_va<a+4 and a<data_va+required for a in xbe.kernel_imports):
            raise PatchError("Reserved data storage overlaps kernel imports")
        if any(data_va<f.va+f.size and f.va<data_va+required for f in analysis.funcs.values()):
            raise PatchError("Reserved data storage overlaps discovered function")
        # The fixture deliberately reads its own diagnostic words. Data
        # references may be present only because this reservation is reviewed.
        expanded,storage=xbe,data_va
    elif data_header is not None:
        from .runtime_structure import append_section
        expanded,storage=append_section(xbe,".xbtdata",size+PATH_CAPACITY+SCRATCH,data_header,writable=True,reviewed=reviewed)
    else:
        if not last.writable or last.executable:raise PatchError("Final section must be writable non-executable storage")
        expanded,storage=expand_tail(xbe,last.index,size+PATH_CAPACITY+SCRATCH)
    blob_va=storage+12;path_va=storage+size;scratch_va=path_va+PATH_CAPACITY
    # Reserve a fixed prefix for the trampoline; link body at actual VA.
    body,entry=compile_payload(cave_va+256,source)
    stub=trampoline(cave_va,target,entry,info["kernel_slots"],storage,blob_va,len(blob),path_va,scratch_va)
    if len(stub)>256:raise PatchError("Runtime trampoline exceeds reserved prefix")
    code=stub+b"\xcc"*(256-len(stub))+body
    padding=_space(expanded,cave_va,len(code),executable=True)
    sec=expanded.section_of_va(cave_va)
    if not sec.flags&2 or padding[0] not in (0,0xcc,0x90) or padding!=bytes([padding[0]])*len(padding):
        raise PatchError("Requires uniform file-backed preloaded executable padding")
    lo,hi=cave_va,cave_va+len(code)
    if lo<=target<hi or lo<=xbe.entry_point<hi or lo<call_va+5 and call_va<hi:
        raise PatchError("Runtime code overlaps entry, original call or callee")
    if any(lo<f.va+f.size and f.va<hi for f in analysis.funcs.values()):
        raise PatchError("Runtime code overlaps discovered function")
    if any(lo<=a<hi for a in list(analysis.xrefs)+list(getattr(analysis,"branch_destinations",()))):
        raise PatchError("Runtime code overlaps discovered reference")
    if any(lo<a+4 and a<hi for a in xbe.kernel_imports):raise PatchError("Runtime code overlaps kernel import")
    data=bytes(12)+blob
    recipes=[Recipe("runtime-config-data","Baked diagnostic identity",storage,bytes(len(data)),data),
             Recipe("runtime-config-code","Linked diagnostic INI reader",cave_va,padding,code,depends_on=["runtime-config-data"]),
             Recipe("runtime-config-hook","Reviewed initialization CALL",call_va,old,b"\xe8"+_rel32(call_va,cave_va),depends_on=["runtime-config-code"])]
    session=checked_session(expanded,recipes)
    result=bytes(session.xbe.data)
    check=Xbe(result)
    if check.kernel_imports!=xbe.kernel_imports or check.entry_point!=xbe.entry_point:raise PatchError("Original executable identity changed structurally")
    manifest={"schema":"xbetune-runtime-probe-v1","source_sha256":original.sha256(),"patched_sha256":hashlib.sha256(result).hexdigest(),
              "configuration":info["descriptor"],"code_va":cave_va,"call_va":call_va,"original_call_target":target,
              "state_va":storage,"enabled_va":storage+4,"load_success_va":storage+8,
              "scratch_bytes":SCRATCH,"runtime_verified":False,"reviewed_hook":True,
              "extended_kernel_imports":xbe.kernel_imports!=original.kernel_imports,"new_data_section":data_header is not None,"reserved_data_storage":data_va is not None,
              "diagnostic_only":True,"requires_unsigned_xbe_support":True}
    return result,manifest

def export(directory,result,manifest,enabled=1):
    """Separate experimental artifact; original XBE and game are untouched."""
    if enabled not in (0,1):raise PatchError("Diagnostic enabled must be 0 or 1")
    if hashlib.sha256(result).hexdigest()!=manifest["patched_sha256"]:raise PatchError("Candidate bytes differ")
    d=manifest["configuration"]
    if R.encode(d) not in result:raise PatchError("Candidate has no matching runtime identity")
    folder=Path(directory)
    folder.mkdir(parents=True,exist_ok=False)
    try:
        exe=folder.joinpath(*d["path"].split("/"));exe.parent.mkdir(parents=True,exist_ok=True);exe.write_bytes(result)
        ini=("["+d["section"]+"]\nenabled="+str(enabled)+"\n").encode("ascii")
        (folder/d["ini_name"]).write_bytes(ini)
        (folder/"runtime-probe.json").write_text(json.dumps({**manifest,"ini_sha256":hashlib.sha256(ini).hexdigest()},indent=2),encoding="utf-8")
    except BaseException:
        shutil.rmtree(folder)
        raise
