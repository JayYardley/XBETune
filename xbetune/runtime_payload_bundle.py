"""Build-time freestanding i386 payload bundles, relocated without a compiler.

Only repository-owned source is compiled in the build environment. The
packaged application reads a fixed bundled JSON artifact; it never fetches
or executes a host compiler or a third-party payload. Integrity hashes
detect corruption, not malicious replacement of the installed package.
"""
import argparse,hashlib,json,shutil,struct,subprocess,tempfile
from pathlib import Path

ENTRIES=("xbt_load_enabled","xbt_load_timing_hz","xbt_load_enabled_and_memory",
         "xbt_load_standard_debug","xbt_load_standard_debug_stream","xbt_load_standard_debug_overlay","xbt_load_standard_debug_metrics","xbt_load_standard_debug_mode","xbt_native_overlay","xbt_native_overlay_selftest","xbt_native_yuy2","xbt_native_live_tick","xbt_native_metrics_tick","xbt_native_metrics_resolved_tick","xbt_offline_event")
BASE=0x40000
ALIGNMENT=256
MAX_CODE=16384
SCHEMA="xbetune-i386-runtime-payload-v1"
SOURCE=Path(__file__).resolve().parents[1]/"runtime"/"ini_reader.c"
BUNDLE=Path(__file__).resolve().with_name("runtime_payloads.json")

def digest(raw):return hashlib.sha256(raw).hexdigest()

def source_digest(raw):
    """Hash canonical LF source; Windows Git checkouts may use CRLF."""
    return digest(raw.replace(b"\r\n",b"\n"))

def _run(args):
    try:return subprocess.check_output(args,stderr=subprocess.STDOUT,timeout=30)
    except (OSError,subprocess.SubprocessError) as exc:raise ValueError("Runtime payload build failed: "+str(exc)) from exc

def link(source,entry,base,*,relocations=False):
    if entry not in ENTRIES or type(base)!=int or not 0x10000<=base<0x7fff0000:
        raise ValueError("Unsupported runtime link request")
    tools={k:shutil.which(k) for k in ("gcc","ld","objcopy","nm")}
    if not all(tools.values()):raise ValueError("Linux i386 build tools required")
    with tempfile.TemporaryDirectory(prefix="xbt-payload-") as t:
        root=Path(t);obj=root/"reader.o";elf=root/"reader.elf";raw=root/"reader.bin";script=root/"reader.ld"
        script.write_text(f"ENTRY({entry})\nSECTIONS {{ . = 0x{base:x}; .text : {{ *(.text*) }} .rodata : {{ *(.rodata*) }} /DISCARD/ : {{ *(.comment) *(.note*) *(.eh_frame*) }} }}\n",encoding="ascii")
        _run([tools["gcc"],"-m32","-ffreestanding","-fno-stack-protector","-fno-pic","-fno-pie",
              "-fno-asynchronous-unwind-tables","-fno-unwind-tables","-Os","-ffunction-sections",
              "-fdata-sections","-Wall","-Wextra","-Werror","-c",str(source),"-o",str(obj)])
        _run([tools["ld"],"-m","elf_i386","--gc-sections","--emit-relocs","-T",str(script),"-o",str(elf),str(obj)])
        _run([tools["objcopy"],"-O","binary",str(elf),str(raw)])
        code=raw.read_bytes()
        symbols=[int(v.split()[0],16) for v in _run([tools["nm"],"-n",str(elf)]).decode("ascii").splitlines()
                 if len(v.split())==3 and v.split()[2]==entry]
        if len(symbols)!=1 or not 0<len(code)<=MAX_CODE or not base<=symbols[0]<base+len(code):
            raise ValueError("Invalid linked payload")
        offsets=elf_relocations(elf.read_bytes(),code,base) if relocations else []
        return code,symbols[0],offsets

def elf_relocations(elf,code,base):
    """Accept only internal ELF32 R_386_32 / R_386_PC32 relocations.

    Reject writable/NOBITS allocated sections, dynamic relocations, undefined
    symbols, out-of-range sites, overlaps and unexpected relocation kinds.
    """
    if len(elf)<52 or elf[:7]!=b"\x7fELF\x01\x01\x01":raise ValueError("Expected little-endian ELF32")
    h=struct.unpack_from("<16sHHIIIIIHHHHHH",elf)
    if h[1]!=2 or h[2]!=3 or h[11]!=40 or not 1<=h[12]<=128 or h[6]+h[12]*40>len(elf):
        raise ValueError("Unexpected linked ELF structure")
    sections=[struct.unpack_from("<10I",elf,h[6]+i*40) for i in range(h[12])]
    alloc={}
    def section_bytes(s):
        off,n=s[4],s[5]
        if off+n>len(elf):raise ValueError("ELF section extent differs")
        return elf[off:off+n]
    for i,s in enumerate(sections):
        if s[2]&2 and s[5]:
            if s[1]!=1 or s[2]&1 or s[3]<base or s[3]+s[5]>base+len(code):
                raise ValueError("Unexpected allocated payload section")
            if section_bytes(s)!=code[s[3]-base:s[3]-base+s[5]]:
                raise ValueError("Linked payload section does not match flat image")
            alloc[i]=s
    if not alloc or min(s[3] for s in alloc.values())!=base:raise ValueError("Payload origin differs")
    used=set();absolute=[]
    for rel in sections:
        if rel[1]==4:raise ValueError("Unexpected RELA section")
        if rel[1]!=9:continue
        target=alloc.get(rel[7])
        if target is None:continue
        if rel[9]!=8 or rel[5]%8 or not 0<=rel[6]<len(sections):raise ValueError("Invalid relocation section")
        sym=sections[rel[6]]
        if sym[1]!=2 or sym[9]!=16 or sym[5]%16:raise ValueError("Invalid relocation symbol table")
        symbols=section_bytes(sym)
        for va,info in struct.iter_unpack("<II",section_bytes(rel)):
            typ,index=info&255,info>>8;off=va-base
            if (typ not in (1,2) or index*16+16>len(symbols) or not target[3]<=va<=target[3]+target[5]-4
                or any(v in used for v in range(off,off+4))):raise ValueError("Unsupported or overlapping payload relocation")
            _,value,_,_,_,shndx=struct.unpack_from("<IIIBBH",symbols,index*16)
            if shndx not in alloc or not alloc[shndx][3]<=value<=alloc[shndx][3]+alloc[shndx][5]:
                raise ValueError("Payload relocation references external or unexpected symbol")
            used.update(range(off,off+4))
            if typ==1:
                value,=struct.unpack_from("<I",code,off)
                if not base<=value<=base+len(code):raise ValueError("Absolute relocation outside payload")
                absolute.append(off)
    return sorted(absolute)

def relocate(record,base):
    if type(base)!=int or not 0x10000<=base<0x7fff0000 or base%ALIGNMENT:
        raise ValueError("Packaged payload requires a 256-byte aligned link address")
    if not isinstance(record,dict) or set(record)!={"code_hex","code_sha256","entry_offset","absolute_offsets"}:
        raise ValueError("Invalid bundled payload record")
    encoded=record["code_hex"]
    if not isinstance(encoded,str) or not 2<=len(encoded)<=2*MAX_CODE or len(encoded)%2:
        raise ValueError("Invalid bundled payload extent")
    code=bytearray.fromhex(encoded)
    entry=record["entry_offset"];offsets=record["absolute_offsets"]
    if (not code or digest(code)!=record["code_sha256"] or type(entry)!=int or not 0<=entry<len(code)
        or not isinstance(offsets,list) or len(offsets)>len(code)//4
        or any(type(v)!=int or not 0<=v<=len(code)-4 for v in offsets)
        or offsets!=sorted(set(offsets)) or any(b-a<4 for a,b in zip(offsets,offsets[1:]))):
        raise ValueError("Invalid bundled relocation metadata")
    for off in offsets:
        old,=struct.unpack_from("<I",code,off)
        if not BASE<=old<=BASE+len(code):raise ValueError("Bundled relocation outside payload")
        struct.pack_into("<I",code,off,old+base-BASE)
    return bytes(code),base+entry

def build(source=SOURCE):
    source=Path(source);source_hash=source_digest(source.read_bytes())
    entries={}
    for entry in ENTRIES:
        code,address,offsets=link(source,entry,BASE,relocations=True)
        record={"code_hex":code.hex(),"code_sha256":digest(code),"entry_offset":address-BASE,"absolute_offsets":offsets}
        # Independent links at widely separated addresses catch unlisted
        # absolute references, relocation assumptions and alignment drift.
        for base in (0x123400,0x20a00000):
            actual,actual_entry,_=link(source,entry,base)
            if relocate(record,base)!=(actual,actual_entry):raise ValueError("Rebased payload differs from independent linker output")
        entries[entry]=record
    if source_digest(source.read_bytes())!=source_hash:raise ValueError("Runtime source changed during bundle build")
    return {"schema":SCHEMA,"source_sha256":source_hash,"base":BASE,"alignment":ALIGNMENT,"entries":entries}

def load(path,entry,base,*,source=None):
    path=Path(path)
    if not path.is_file() or path.is_symlink() or path.stat().st_size>512*1024:raise ValueError("Missing or oversized packaged runtime payload")
    data=json.loads(path.read_text(encoding="ascii"))
    if (not isinstance(data,dict) or data.get("schema")!=SCHEMA or data.get("base")!=BASE
        or data.get("alignment")!=ALIGNMENT or not isinstance(data.get("entries"),dict)
        or set(data["entries"])!=set(ENTRIES) or entry not in ENTRIES):
        raise ValueError("Invalid packaged runtime payload")
    sha=data.get("source_sha256")
    if not isinstance(sha,str) or len(sha)!=64 or any(c not in "0123456789abcdef" for c in sha):
        raise ValueError("Invalid bundled source identity")
    if source is not None and Path(source).is_file() and source_digest(Path(source).read_bytes())!=sha:
        raise ValueError("Packaged runtime source identity differs")
    return relocate(data["entries"][entry],base)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out",type=Path,default=BUNDLE);a=p.parse_args()
    data=build()
    with a.out.open("x",encoding="ascii") as f:json.dump(data,f,sort_keys=True,separators=(",",":"))
    print(f"Verified {len(ENTRIES)} independent i386 runtime payloads: {a.out}")
if __name__=="__main__":main()
