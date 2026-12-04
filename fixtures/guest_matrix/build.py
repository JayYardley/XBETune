"""Build controlled original Xbox guest cases; never process private games."""
import hashlib,json,os,shutil,struct,subprocess,sys
from pathlib import Path
from types import SimpleNamespace
from xbetune.xbe import Xbe
from xbetune.runtime_config import descriptor,encode
from xbetune.runtime_inject import build
from xbetune.runtime_io import REQUIRED

ROOT=Path(__file__).resolve().parents[2]
FIX=Path(__file__).resolve().parent
STAGES=[("default.xbe",1,r"\Device\CdRom0;Engine\game.xbe"),("Engine/game.xbe",0,r"\Device\CdRom0;Extras\Demos\game.xbe"),("Extras/Demos/game.xbe",1,"")]

def compile_xbe(nxdk,work,source,header=""):
    work.mkdir(parents=True)
    shutil.copyfile(FIX/source,work/"main.c")
    shutil.copyfile(ROOT/"runtime/ini_reader.c",work/"ini_reader.c")
    (work/"fixture.h").write_text(header,encoding="ascii")
    (work/"Makefile").write_text("XBE_TITLE = XBETune-Matrix\nSRCS = $(CURDIR)/main.c\ninclude $(NXDK_DIR)/Makefile\n",encoding="ascii")
    subprocess.run(["make","NXDK_DIR="+str(nxdk),"-j4"],cwd=work,check=True)
    return (work/"bin/default.xbe").read_bytes()

def put(folder,path,data):
    dest=folder.joinpath(*path.split("/"));dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)

def unique_va(x,marker):
    raw=bytes(x.data)
    off=raw.find(marker)
    if off<0 or raw.find(marker,off+1)>=0:raise ValueError("Missing or ambiguous fixture marker")
    va=x.off_to_va(off)
    if va is None:raise ValueError("Unmapped fixture marker")
    return va

def pack(nxdk,media,out):
    subprocess.run([str(nxdk/"tools/extract-xiso/build/extract-xiso"),"-c",str(media),str(out)],check=True)
    if not out.is_file():raise ValueError("Missing packed image")

def main(nxdk,out):
    out.mkdir(parents=True,exist_ok=False)
    buildroot=out/"build";buildroot.mkdir()
    media=buildroot/"chain";media.mkdir()
    lines=[]
    for stage,(path,value,next_path) in enumerate(STAGES):
        d=descriptor(path,"a"*64,"chain","xbetune.ini")
        blob=encode(d)
        header="#define STAGE "+str(stage)+"\n#define EXPECTED "+str(value)+"\n#define NEXT_PATH "+json.dumps(next_path)+"\nstatic const unsigned char fixture_blob[]={"+",".join(map(str,blob))+"};\n"
        put(media,path,compile_xbe(nxdk,buildroot/("stage"+str(stage)),"chain.c",header))
        lines.append("["+d["section"]+"]\nenabled="+str(value)+"\n")
    ini="\n".join(lines).encode("ascii")
    put(media,"xbetune.ini",ini)
    pack(nxdk,media,out/"chain-good.iso")
    # Same binaries, wrong value in the nested stage; must fail at stage 1.
    put(media,"xbetune.ini",ini.replace(b"enabled=0",b"enabled=1"))
    pack(nxdk,media,out/"chain-wrong.iso")
    raw=compile_xbe(nxdk,buildroot/"injection","inject.c")
    x=Xbe(raw)
    assert set(REQUIRED.values())<=set(x.kernel_imports.values())
    hook=unique_va(x,b"\xb8\x48\x54\x42\x58")+5
    cave=unique_va(x,b"XBTCAVE!")+8
    # Marker is 8 bytes: XBTCAVE!
    data=unique_va(x,struct.pack("<4I",0x13579bdf,0x2468ace0,0x58425444,0x9fe18765))+16
    # Fixture-only reviewed assembly: direct CALL and 8192 INT3 bytes;
    # storage is explicitly declared and intentionally read by the fixture.
    assert x.read_va(hook,1)==b"\xe8"
    assert x.read_va(cave,8192)==b"\xcc"*8192
    assert x.read_va(data,32768)==bytes(32768)
    analysis=SimpleNamespace(disasm_function=lambda va:[(hook,5,"call","fixture_target")],funcs={},xrefs={},branch_destinations=())
    patched,manifest=build(x,analysis,path="default.xbe",ini_name="xbetune.ini",call_va=hook,cave_va=cave,data_va=data,reviewed=True)
    (out/"injection-manifest.json").write_text(json.dumps(manifest,indent=2))
    section=manifest["configuration"]["section"]
    for label,binary,config in (("baseline",raw,None),("enabled",patched,1),("disabled",patched,0),("missing",patched,None)):
        folder=buildroot/("case-"+label);folder.mkdir()
        put(folder,"default.xbe",binary)
        if config is not None:put(folder,"xbetune.ini",("["+section+"]\nenabled="+str(config)+"\n").encode("ascii"))
        pack(nxdk,folder,out/("inject-"+label+".iso"))
    # Real reviewed timing consumer: original code divides cycle counts
    # by a writable Hz value. Identical patched XBE for all four INIs.
    from xbetune.hardware_config import stock
    from xbetune.ini_editor import Document
    raw=compile_xbe(nxdk,buildroot/"timing","inject.c","#define TIMING_FIXTURE 1\n")
    x=Xbe(raw)
    hook=unique_va(x,b"\xb8\x48\x54\x42\x58")+5
    cave=unique_va(x,b"XBTCAVE!")+8
    data=unique_va(x,struct.pack("<4I",0x13579bdf,0x2468ace0,0x58425444,0x9fe18765))+16
    hz=unique_va(x,struct.pack("<5I",0x10293847,0x56473829,0x58425454,0x8ace1357,733333333))+16
    # Compiler may inline the fixture calculation multiple times. All
    # such references are known by source review, select first exact DIV.
    marker=b"\xf7\x35"+struct.pack("<I",hz)
    reads=[x.off_to_va(i) for i in range(len(raw)) if raw.startswith(marker,i)]
    reads=[va for va in reads if va is not None and x.section_of_va(va).executable]
    assert reads
    analysis=SimpleNamespace(disasm_function=lambda va:[(hook,5,"call","fixture_target")]+[(r,6,"div","dword ptr [hz]") for r in reads],funcs={},xrefs={hz:reads},branch_destinations=())
    patched,manifest=build(x,analysis,path="default.xbe",ini_name="xbetune.ini",call_va=hook,cave_va=cave,data_va=data,reviewed=True,timing_va=hz,timing_read_va=reads[0],timing_reviewed=True)
    (out/"timing-manifest.json").write_text(json.dumps(manifest,indent=2))
    sec=manifest["configuration"]["section"]
    initial=("["+sec+"]\n"+"".join(k+"="+str(v)+"\n" for k,v in stock().items())+"runtime_consumer=reviewed_timing_hz\n").encode("ascii")
    for label,mode in (("baseline",None),("stock",0),("corrected",1),("firmware",2),("missing",None)):
        folder=buildroot/("timing-"+label);folder.mkdir()
        put(folder,"default.xbe",raw if label=="baseline" else patched)
        if mode is not None:
            doc=Document(initial)
            doc.set_hardware(sec,{**stock(),"cpu_hz":1400000000 if mode else 733333333,"timing_mode":mode})
            put(folder,"xbetune.ini",doc.render())
        pack(nxdk,folder,out/("timing-"+label+".iso"))
    # Test both section allocation and real loader import relocation.
    # The original nxdk fixture intentionally omits XeImageFileName;
    # source-reviewed direct compiler-generated import references only.
    from xbetune.import_relocation import inventory
    raw=compile_xbe(nxdk,buildroot/"relocated","inject.c","#define RELOCATED_FIXTURE 1\n#define MISSING_IMPORT_FIXTURE 1\n")
    x=Xbe(raw)
    hook=unique_va(x,b"\xb8\x48\x54\x42\x58")+5
    analysis=SimpleNamespace(disasm_function=lambda va:[(hook,5,"call","fixture_target")],funcs={},xrefs={},branch_destinations=())
    report=inventory(x)
    assert not report["ambiguous_count"]
    assert 326 not in x.kernel_imports.values()
    approval={"source_sha256":x.sha256(),"all_consumers_reviewed":True,
              "operand_vas":[r["operand_va"] for r in report["references"]]}
    patched,manifest=build(x,analysis,path="default.xbe",ini_name="xbetune.ini",call_va=hook,cave_va=None,reviewed=True,relocate_headers=True,import_review=approval)
    (out/"relocated-manifest.json").write_text(json.dumps(manifest,indent=2))
    (out/"relocated-review.json").write_text(json.dumps(report,indent=2))
    section=manifest["configuration"]["section"]
    for label,binary,enabled in (("baseline",raw,None),("enabled",patched,1),("disabled",patched,0),("missing",patched,None)):
        folder=buildroot/("relocated-"+label);folder.mkdir()
        put(folder,"default.xbe",binary)
        if enabled is not None:put(folder,"xbetune.ini",("["+section+"]\nenabled="+str(enabled)+"\n").encode("ascii"))
        pack(nxdk,folder,out/("relocated-"+label+".iso"))
    shutil.rmtree(buildroot)
    (out/"SHA256SUMS").write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest()+"  "+p.name+"\n" for p in sorted(out.iterdir())))

if __name__=="__main__":main(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
