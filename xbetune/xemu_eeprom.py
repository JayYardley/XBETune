"""Private emulator video profile, based on documented Xbox EEPROM fields.
https://xboxdevwiki.net/EEPROM
Xemu generates the original security block. Never edit the user's EEPROM.
"""
import struct,subprocess,time
from pathlib import Path
from .process_utils import background_process_kwargs,background_windows

MASK=0xffffffff
NTSC={0x00400100:"NTSC-M",0x00400200:"NTSC-J"}

def checksum(data):
    if len(data)%4:raise ValueError("EEPROM checksum input must contain DWORDs")
    total=sum(v[0] for v in struct.iter_unpack("<I",data))
    return ~((total&MASK)+(total>>32))&MASK

def video_profile(raw):
    if len(raw)!=256:raise ValueError("Expected a 256-byte Xbox EEPROM")
    if struct.unpack_from("<I",raw,0x30)[0]!=checksum(raw[0x34:0x60]):raise ValueError("EEPROM factory checksum is invalid")
    if struct.unpack_from("<I",raw,0x60)[0]!=checksum(raw[0x64:0xc0]):raise ValueError("EEPROM user checksum is invalid")
    standard,=struct.unpack_from("<I",raw,0x58)
    flags,=struct.unpack_from("<I",raw,0x94)
    return {"video_standard":NTSC.get(standard,"PAL or unknown"),"480p":bool(flags&0x80000),"720p":bool(flags&0x20000),"1080i":bool(flags&0x40000),"widescreen":bool(flags&0x10000)}

def enable_hd(raw):
    info=video_profile(raw)
    if info["video_standard"] not in NTSC.values():
        raise ValueError("720p testing requires an NTSC EEPROM. Clear the custom EEPROM field to use xemu's generated NTSC test EEPROM.")
    out=bytearray(raw)
    flags,=struct.unpack_from("<I",out,0x94)
    struct.pack_into("<I",out,0x94,(flags|0xa0000)&~0x40000)
    struct.pack_into("<I",out,0x60,checksum(out[0x64:0xc0]))
    profile=video_profile(out)
    if not profile["480p"] or not profile["720p"] or profile["1080i"]:raise ValueError("EEPROM HD flag readback failed")
    return bytes(out),profile

def prepare_private(path,config,exe,*,stopped=lambda:False,progress=lambda _:None,seconds=20):
    """Generate using xemu with the guest CPUs stopped, then configure its private copy."""
    path=Path(path)
    generated=not path.exists()
    if generated:
        if not exe:raise ValueError("Xemu executable is required to create the automatic test EEPROM")
        progress("Generating private xemu EEPROM before boot…")
        with (path.parent/"eeprom-setup.log").open("wb") as log:
            proc=subprocess.Popen([str(Path(exe).resolve()),"-config_path",str(config),"-S","-snapshot","-nic","none","-display","none"],cwd=path.parent,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,**background_process_kwargs())
            background_windows(proc)
            try:
                deadline=time.monotonic()+seconds
                while not stopped() and time.monotonic()<deadline:
                    if path.is_file() and path.stat().st_size==256:break
                    if proc.poll() is not None:break
                    time.sleep(.1)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=4)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=4)
        if stopped():raise ValueError("Cancelled")
        if not path.is_file() or path.stat().st_size!=256:raise ValueError("Xemu could not generate a test EEPROM before boot. Check firmware setup or supply a valid NTSC EEPROM.")
    if stopped():raise ValueError("Cancelled")
    new,profile=enable_hd(path.read_bytes())
    path.write_bytes(new)
    if path.read_bytes()!=new:raise ValueError("Private EEPROM readback failed")
    profile.update(source="xemu_generated" if generated else "private_custom_copy",avpack="hdtv",surface_scale=1)
    progress("Test EEPROM verified: "+profile["video_standard"]+", 480p and 720p enabled, 1080i disabled.")
    return profile
