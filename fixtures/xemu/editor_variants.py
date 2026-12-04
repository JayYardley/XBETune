"""Build INI variants using the same lossless editor model as the GUI."""
from pathlib import Path
import hashlib,shutil,sys
from xbetune import ini_editor as I,hardware_config as H

def main(root):
    root=Path(root)
    ini=root/"bin/xbetune.ini";d=I.load(ini)
    key=next(k for k,v in d.members.items() if v["kind"]=="hardware")
    out=root/"editor-variants";out.mkdir()
    binary=(root/"bin/default.xbe").read_bytes()
    for name,values in (("stock",H.stock()),("upgraded",{**H.stock(),"cpu_hz":1400000000,"ram_mb":128,"timing_mode":1}),("firmware",{**H.stock(),"cpu_hz":1400000000,"ram_mb":128,"timing_mode":2})):
        folder=out/name;folder.mkdir()
        d=I.load(ini);d.set_hardware(key,values)
        I.save(ini,d,destination=folder/ini.name)
        (folder/"default.xbe").write_bytes(binary)
    # Missing exact section; preserve all old fixture checks.
    folder=out/"missing";folder.mkdir()
    lines=ini.read_text(encoding="ascii").splitlines(keepends=True)
    index=lines.index("["+key+"]\n")
    end=next((i for i in range(index+1,len(lines)) if lines[i].startswith("[")),len(lines))
    (folder/ini.name).write_text("".join(lines[:index]+lines[end:]),encoding="ascii")
    (folder/"default.xbe").write_bytes(binary)
    (out/"SHA256SUMS").write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest()+"  "+p.relative_to(out).as_posix()+"\n" for p in sorted(out.glob("*/*"))),encoding="ascii")
if __name__=="__main__":main(sys.argv[1])
