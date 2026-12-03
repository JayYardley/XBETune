"""Explicitly approved FTP upload to a fresh isolated Xbox test directory.

No overwrites of existing games, remote deletion, arbitrary FTP commands,
automatic launch, stored credentials, or public report addresses.
FTP is unencrypted; use a trusted private network only.
"""
import ftplib
import hashlib
import ipaddress
import re
from pathlib import Path
from uuid import uuid4
from . import auto_pipeline as A
from .game_coverage import _safe_tree

class DeploymentError(ValueError):pass

def local_address(host):
    try:ip=ipaddress.IPv4Address(host.strip())
    except ValueError as e:raise DeploymentError("Enter the Xbox's local IPv4 address") from e
    nets=("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","127.0.0.0/8")
    if not any(ip in ipaddress.IPv4Network(n) for n in nets):raise DeploymentError("FTP deployment is restricted to a trusted local IPv4 network")
    return str(ip)

def component(name):
    # Conservative interoperable subset of FATX. Never silently rename game
    # assets, since the executable may refer to their exact names.
    if not isinstance(name,str) or not 1<=len(name)<=42 or name in (".","..") or name.endswith((" ",".")) or not re.fullmatch(r"[A-Za-z0-9 _!#$%&'()+,.;=@\[\]^{}~-]+",name):
        raise DeploymentError("Unsupported FATX filename: "+repr(name))
    return name

def inventory(root):
    root=Path(root)
    if root.is_symlink():raise DeploymentError("Linked game folder")
    files=_safe_tree(root);seen={};dirs=set();items=[]
    for p in files:
        rel=p.relative_to(root).parts
        for i in range(1,len(rel)+1):
            path=tuple(component(v) for v in rel[:i]);key=tuple(v.lower() for v in path)
            is_dir=i<len(rel)
            if key in seen and seen[key]!=(path,is_dir):raise DeploymentError("Case-insensitive FATX path collision")
            seen[key]=(path,is_dir)
            if is_dir:dirs.add(path)
        size=p.stat().st_size
        if size>0xffffffff:raise DeploymentError("File exceeds FATX size limit")
        items.append((rel,p,size))
    if not any(rel==("default.xbe",) for rel,_,_ in items):raise DeploymentError("Prepared default.xbe missing")
    return sorted(dirs,key=lambda p:(len(p),p)),sorted(items,key=lambda v:(v[0]==("default.xbe",),v[0]))

def free_bytes(ftp,drive):
    """Only accept explicit bytes in a successful single-line response.

    UnleashX documents SITE FREESPACE <Drive Letter>; other dashboards and
    ambiguous or unitless responses are deliberately treated as unknown.
    """
    if drive not in ("E","F","G"):raise DeploymentError("Unsupported test drive")
    try:reply=ftp.sendcmd("SITE FREESPACE "+drive)
    except (ftplib.error_perm,ftplib.error_temp,ftplib.error_reply,AttributeError):return None
    m=re.fullmatch(r"2\d\d[ -](?:Free space:\s*)?(\d{1,16})\s+bytes(?:\s+free)?\.?",reply.strip(),re.I)
    return int(m.group(1)) if m else None

def required_bytes(items):
    # Round to a conservative 64 KiB cluster per file, plus directory
    # allowance and 32 MiB spare space; not an exact FATX allocation model.
    return sum(((size+65535)//65536)*65536+65536 for _,_,size in items)+32*1048576

def deploy(root,host,username,password,drive,expected_sha256,*,approved=False,allow_unknown_space=False,progress=lambda t:None,stopped=lambda:False,ftp_factory=ftplib.FTP):
    if approved is not True:raise DeploymentError("Explicit transfer approval required")
    host=local_address(host)
    if drive not in ("E","F","G"):raise DeploymentError("Choose E, F or G test storage")
    if not all(isinstance(v,str) and 0<len(v)<=128 and not any(ord(c)<32 or ord(c)>126 for c in v) for v in (username,password)):
        raise DeploymentError("Invalid FTP credentials")
    root=Path(root)
    dirs,items=inventory(root)
    if A.digest(root/"default.xbe")!=expected_sha256:raise DeploymentError("Test executable changed")
    # New root directly under selected drive; MKD must succeed. Do not use
    # CWD fallback for existing directories. Use a high-entropy unique name.
    remote="xbetune-test-"+uuid4().hex[:24]
    created=False;ftp=None;count=0
    def check():
        if stopped():raise DeploymentError("Transfer cancelled")
    try:
        check()
        ftp=ftp_factory()
        ftp.connect(host,21,timeout=10)
        ftp.login(username,password)
        ftp.set_pasv(True)
        # Force data connections to the control peer (Python FTP default).
        if hasattr(ftp,"trust_server_pasv_ipv4_address"):ftp.trust_server_pasv_ipv4_address=False
        ftp.cwd("/"+drive)
        free=free_bytes(ftp,drive);needed=required_bytes(items)
        if free is not None and free<needed:raise DeploymentError("Insufficient reported drive space: need approximately "+str((needed+1048575)//1048576)+" MiB")
        if free is None and allow_unknown_space is not True:raise DeploymentError("Dashboard did not return an unambiguous free-space count. Check available space manually and explicitly allow unknown capacity.")
        progress("Drive capacity checked" if free is not None else "Drive capacity manually confirmed; automatic measurement unavailable")
        check()
        ftp.mkd(remote);created=True
        ftp.cwd(remote)
        base=ftp.pwd()
        # Common Xbox dashboards expose /F or /F:. Refuse unknown aliases.
        if base.rstrip("/").lower() not in ("/"+drive.lower()+"/"+remote, "/"+drive.lower()+":/"+remote):
            raise DeploymentError("FTP server did not enter the expected isolated directory")
        for parts in dirs:
            check();ftp.mkd("/".join(parts))
        for rel,p,size in items:
            check()
            if p.is_symlink() or not p.is_file() or p.stat().st_size!=size:raise DeploymentError("Local test files changed")
            name="/".join(rel);progress(f"Uploading {count+1}/{len(items)}: {name}")
            digest=hashlib.sha256();sent=0
            def uploaded(chunk):
                nonlocal sent
                check();sent+=len(chunk);digest.update(chunk)
            with p.open("rb") as f:ftp.storbinary("STOR "+name,f,blocksize=65536,callback=uploaded)
            if sent!=size:raise DeploymentError("Local file changed during upload")
            local_hash=digest.hexdigest()
            if rel==("default.xbe",) and local_hash!=expected_sha256:raise DeploymentError("Uploaded XBE identity mismatch")
            received=0;verify=hashlib.sha256()
            def downloaded(chunk):
                nonlocal received
                check();received+=len(chunk)
                if received>size:raise DeploymentError("Remote file exceeds expected length")
                verify.update(chunk)
            ftp.retrbinary("RETR "+name,downloaded,blocksize=65536)
            if received!=size or verify.hexdigest()!=local_hash:raise DeploymentError("Remote file read-back mismatch: "+name)
            count+=1
        return {"remote_path":drive+":\\"+remote,"files_verified":count,"patched_sha256":expected_sha256}
    except Exception as exc:
        # Never remove remotely, even if we created the folder. A partial
        # transfer can be cleaned up by the console owner; retry gets new root.
        where=f" Partial folder: {drive}:\\{remote}. Do not launch it." if created else ""
        if isinstance(exc,DeploymentError):raise DeploymentError(str(exc)+where) from None
        # FTP server responses could echo credentials. Do not propagate them.
        raise DeploymentError("FTP connection or transfer failed ("+type(exc).__name__+")."+where) from None
    finally:
        if ftp is not None:
            try:ftp.close()
            except Exception:pass

def deploy_current(folder,s,host,username,password,drive,allow_unknown_space=False,*,approved=False,progress=lambda t:None,stopped=lambda:False,ftp_factory=ftplib.FTP):
    if s.get("phase")!="test" or s.get("hardware",{}).get("environment")!="original_xbox":raise DeploymentError("No original Xbox test is ready")
    out,_=A.current_manifest(folder,s)
    A.validate_test_media(folder,s)
    if s["current"].get("game_folder")!="game":raise DeploymentError("Prepare the complete game folder before FTP deployment")
    return deploy(out.parent/"game",host,username,password,drive,s["current"]["sha256"],approved=approved,allow_unknown_space=allow_unknown_space,progress=progress,stopped=stopped,ftp_factory=ftp_factory)
