"""Generate original fixture descriptors, not a self-referential XBE hash."""
from pathlib import Path
import sys
from xbetune.runtime_config import descriptor,encode
from xbetune.patch_config import parser
from io import StringIO

def generate(root):
    root=Path(root)
    (root/"bin").mkdir(exist_ok=True)
    p=parser()
    h=["/* Generated fixture-only identities. */"]
    for name,value in (("positive",1),("negative",0),("missing",None)):
        # Synthetic stable identity, not the final fixture XBE checksum.
        d=descriptor("default.xbe","a"*64,"fixture-"+name,"xbetune.ini")
        blob=encode(d)
        h.append("static const unsigned char "+name+"_blob[] = {"+",".join(str(b) for b in blob)+"};")
        if value is not None:p[d["section"]]={"enabled":str(value)}
    for name,cpu,ram,mode in (("stock",733333333,64,0),("upgraded",1400000000,128,1),("invalid",0,64,1)):
        d=descriptor("default.xbe","a"*64,"hardware-"+name,"xbetune.ini")
        blob=encode(d)
        h.append("static const unsigned char "+name+"_blob[] = {"+",".join(map(str,blob))+"};")
        p[d["section"]]={"cpu_hz":str(cpu),"ram_mb":str(ram),"gpu_hz":"0","timing_mode":str(mode)}
    d=descriptor("default.xbe","b"*64,"hardware-profile","xbetune.ini")
    h.append("static const unsigned char editor_blob[] = {"+",".join(map(str,encode(d)))+"};")
    p[d["section"]]={"cpu_hz":"733333333","ram_mb":"64","gpu_hz":"233000000","timing_mode":"0","runtime_consumer":"fixture_only"}
    (root/"fixture_descriptors.h").write_text("\n".join(h)+"\n",encoding="ascii")
    out=StringIO();p.write(out)
    (root/"bin"/"xbetune.ini").write_bytes(out.getvalue().encode("ascii"))

if __name__=="__main__":generate(sys.argv[1])
