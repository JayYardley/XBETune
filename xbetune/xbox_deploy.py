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

LIBRARY="XBETune Library"

def ensure_library(ftp,drive,parts):
    """Create/reuse exactly one shared directory; verify FTP CWD before use."""
    base=ftp.pwd()
    try:
        ftp.cwd(LIBRARY)
    except (ftplib.error_perm,ftplib.error_temp):
        ftp.cwd(base)
        try:ftp.mkd(LIBRARY)
        except (ftplib.error_perm,ftplib.error_temp):pass # concurrent creator; verify below
        ftp.cwd(LIBRARY)
    suffix="/"+"/".join((*parts,LIBRARY))
    if ftp.pwd().rstrip("/").casefold() not in (("/"+drive+suffix).casefold(),("/"+drive+":"+suffix).casefold()):raise DeploymentError("Could not verify XBETune Library directory")
    ftp.cwd(base)
    if ftp.pwd().rstrip("/").casefold()!=base.rstrip("/").casefold():raise DeploymentError("Could not return to selected game folder")
    return LIBRARY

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

def destination(value):
    if not isinstance(value,str) or len(value)>240:raise DeploymentError("Enter a destination such as F:\\Games\\My Game")
    m=re.fullmatch(r"([EFG])(?::(?:[\\/](.*))?)?",value.strip(),re.I)
    if not m:raise DeploymentError("Choose a path on E:, F: or G:")
    tail=(m.group(2) or "").replace("\\","/").rstrip("/")
    parts=tuple(component(v) for v in tail.split("/")) if tail else ()
    return m.group(1).upper(),parts

def enter_destination(ftp,drive,parts):
    ftp.cwd("/"+drive)
    for part in parts:ftp.cwd(part)
    suffix="/"+"/".join(parts) if parts else ""
    if ftp.pwd().rstrip("/").casefold() not in (("/"+drive+suffix).casefold(),("/"+drive+":"+suffix).casefold()):
        raise DeploymentError("FTP server did not enter the selected destination")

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

def deploy(root,host,username,password,drive,expected_sha256,*,approved=False,allow_unknown_space=False,expected_members=None,expected_configuration=None,progress=lambda t:None,stopped=lambda:False,ftp_factory=ftplib.FTP):
    if approved is not True:raise DeploymentError("Explicit transfer approval required")
    host=local_address(host)
    drive,parts=destination(drive)
    if not all(isinstance(v,str) and 0<len(v)<=128 and not any(ord(c)<32 or ord(c)>126 for c in v) for v in (username,password)):
        raise DeploymentError("Invalid FTP credentials")
    root=Path(root)
    dirs,items=inventory(root)
    if A.digest(root/"default.xbe")!=expected_sha256:raise DeploymentError("Test executable changed")
    if expected_members is not None:
        # For multi-XBE games the current bundle digest is NOT the digest
        # of default.xbe. Verify each independently before any FTP contact.
        if not isinstance(expected_members,dict) or not 1<=len(expected_members)<=128:
            raise DeploymentError("Missing bounded per-XBE deployment inventory")
        actual={("/".join(rel)).casefold():(p,size)
                for rel,p,size in items if rel[-1].casefold().endswith(".xbe")}
        if set(actual)!=set(expected_members):
            raise DeploymentError("Complete-game XBE paths do not match prepared manifest")
        for key,want in expected_members.items():
            if (not isinstance(key,str) or key!=key.casefold()
                or not isinstance(want,str)
                or not re.fullmatch(r"[0-9a-f]{64}",want)):
                raise DeploymentError("Invalid per-XBE deployment digest")
            if A.digest(actual[key][0])!=want:
                raise DeploymentError("A prepared game executable changed before transfer")
    config_name=None
    config_sha=None
    if expected_configuration is not None:
        if (not isinstance(expected_configuration,dict)
            or not isinstance(expected_configuration.get("name"),str)
            or not re.fullmatch(r"xbetune(?:-[1-9][0-9]{0,3})?\.ini",
                                expected_configuration["name"])
            or not isinstance(expected_configuration.get("sha256"),str)
            or not re.fullmatch(r"[0-9a-f]{64}",
                                expected_configuration["sha256"])):
            raise DeploymentError("Invalid prepared configuration identity")
        config_name=expected_configuration["name"]
        config_sha=expected_configuration["sha256"]
        if ((config_name,) not in {rel for rel,_,_ in items}
            or A.digest(root/config_name)!=config_sha):
            raise DeploymentError("Prepared XBETune INI changed before transfer")
    # New root directly under selected drive; MKD must succeed. Do not use
    # CWD fallback for existing directories. Use a high-entropy unique name.
    remote="xbetune-test-"+uuid4().hex[:24]
    library_parts=(*parts,LIBRARY,remote)
    if any(len(drive+":\\"+"\\".join((*library_parts,*rel)))>240 for rel,_,_ in items):raise DeploymentError("FATX path too long inside XBETune Library")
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
        enter_destination(ftp,drive,parts)
        free=free_bytes(ftp,drive);needed=required_bytes(items)
        if free is not None and free<needed:raise DeploymentError("Insufficient reported drive space: need approximately "+str((needed+1048575)//1048576)+" MiB")
        if free is None and allow_unknown_space is not True:raise DeploymentError("Dashboard did not return an unambiguous free-space count. Check available space manually and explicitly allow unknown capacity.")
        if free is None:progress("Dashboard cannot report free space; proceeding with user-approved transfer.")
        progress("Drive capacity checked" if free is not None else "Drive capacity manually confirmed; automatic measurement unavailable")
        check()
        ensure_library(ftp,drive,parts);ftp.cwd(LIBRARY)
        ftp.mkd(remote);created=True
        ftp.cwd(remote)
        base=ftp.pwd()
        # Common Xbox dashboards expose /F or /F:. Refuse unknown aliases.
        suffix="/"+"/".join(library_parts)
        if base.rstrip("/").lower() not in (("/"+drive+suffix).lower(),("/"+drive+":"+suffix).lower()):
            raise DeploymentError("FTP server did not enter the expected isolated directory")
        for subdir in dirs:
            check();ftp.mkd("/".join(subdir))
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
            if (expected_members is not None and rel[-1].casefold().endswith(".xbe")
                and expected_members[("/".join(rel)).casefold()]!=local_hash):
                raise DeploymentError("Multi-XBE changed while uploading: "+name)
            if config_name is not None and rel==(config_name,) and local_hash!=config_sha:
                raise DeploymentError("XBETune INI changed while uploading")
            received=0;verify=hashlib.sha256()
            def downloaded(chunk):
                nonlocal received
                check();received+=len(chunk)
                if received>size:raise DeploymentError("Remote file exceeds expected length")
                verify.update(chunk)
            ftp.retrbinary("RETR "+name,downloaded,blocksize=65536)
            if received!=size or verify.hexdigest()!=local_hash:raise DeploymentError("Remote file read-back mismatch: "+name)
            count+=1
        return {"remote_path":drive+":\\"+"\\".join(library_parts),"files_verified":count,"patched_sha256":expected_sha256,"launch_filename":"default.xbe"}
    except Exception as exc:
        # Never remove remotely, even if we created the folder. A partial
        # transfer can be cleaned up by the console owner; retry gets new root.
        where=" Partial folder: "+drive+":\\"+"\\".join(library_parts)+". Do not launch it." if created else ""
        if isinstance(exc,DeploymentError):raise DeploymentError(str(exc)+where) from None
        # FTP server responses could echo credentials. Do not propagate them.
        raise DeploymentError("FTP connection or transfer failed ("+type(exc).__name__+")."+where) from None
    finally:
        if ftp is not None:
            try:ftp.close()
            except Exception:pass

def deploy_current(folder,s,host,username,password,drive,allow_unknown_space=False,replace_existing=False,*,approved=False,progress=lambda t:None,stopped=lambda:False,ftp_factory=ftplib.FTP):
    if s.get("phase")!="test" or s.get("hardware",{}).get("environment")!="original_xbox":raise DeploymentError("No original Xbox test is ready")
    from .qualification import waiting
    if waiting(s):raise DeploymentError("Diagnostic control preparation is not finished")
    out,meta=A.current_manifest(folder,s)
    A.validate_test_media(folder,s)
    if replace_existing:
        from .replacement_deploy import deploy_session
        return deploy_session(folder,s,out,meta,host,username,password,drive,approved=approved,allow_unknown_space=allow_unknown_space,progress=progress,stopped=stopped,ftp_factory=ftp_factory)
    if s["current"].get("incremental"):
        info=s["current"]["incremental"]
        if info.get("kind")!="single":raise DeploymentError("Linked executables retain original paths; use a separate working installation and copy changed files manually")
        from .replacement_deploy import history_location,known_receipts
        sessions,history=history_location(folder)
        known=known_receipts(Path(folder)/"deployment-backups",s["source_sha256"],sessions=sessions,history=history,stopped=stopped)
        return deploy_incremental(out.parent/info["directory"],info,host,username,password,drive,approved=approved,allow_unknown_space=allow_unknown_space,progress=progress,stopped=stopped,ftp_factory=ftp_factory,known=known)
    if s["current"].get("game_folder")!="game":raise DeploymentError("Prepare the complete game folder before FTP deployment")
    if str(s["current"].get("key","")).startswith("multi:"):
        # multi_game.verify returns <test>/game/default.xbe; the previous
        # single-XBE branch incorrectly addressed <test>/game/game and used
        # the JSON bundle digest as though it were the root XBE SHA-256.
        rows=meta.get("members",[])
        if not isinstance(rows,list) or not 1<=len(rows)<=128:
            raise DeploymentError("Invalid complete-game executable manifest")
        hashes={}
        primary=None
        for row in rows:
            if not isinstance(row,dict):
                raise DeploymentError("Invalid complete-game member")
            name=row.get("path")
            sha=row.get("patched_sha256")
            if (not isinstance(name,str) or not name or
                not isinstance(sha,str) or not re.fullmatch(r"[0-9a-f]{64}",sha)):
                raise DeploymentError("Invalid complete-game XBE identity")
            key=name.replace("\\","/").casefold()
            if key in hashes:
                raise DeploymentError("Duplicate complete-game XBE path")
            hashes[key]=sha
            if key=="default.xbe":
                primary=sha
        if primary is None or A.digest(out)!=primary:
            raise DeploymentError("Root launcher identity differs from complete-game bundle")
        config=meta.get("configuration")
        receipt=deploy(out.parent,host,username,password,drive,primary,
                       approved=approved,allow_unknown_space=allow_unknown_space,
                       expected_members=hashes,expected_configuration=config,
                       progress=progress,stopped=stopped,ftp_factory=ftp_factory)
        # The receipt is bound to the *bundle* for Suite sessions, and
        # separately records the readback root XBE hash. Do not confuse them.
        receipt["primary_xbe_sha256"]=primary
        receipt["bundle_sha256"]=s["current"]["sha256"]
        receipt["patched_sha256"]=s["current"]["sha256"]
        receipt["deployment_kind"]="multi_complete"
        if config is not None:
            receipt["configuration_sha256"]=config["sha256"]
        return receipt
    return deploy(out.parent/"game",host,username,password,drive,s["current"]["sha256"],approved=approved,allow_unknown_space=allow_unknown_space,progress=progress,stopped=stopped,ftp_factory=ftp_factory)


def deploy_incremental(root,info,host,username,password,path,*,approved=False,allow_unknown_space=False,progress=lambda t:None,stopped=lambda:False,ftp_factory=ftplib.FTP,known=None):
    """Add a sealed, unique pair to the already installed matching game."""
    from .incremental_output import verify_tree,pair_names
    from .patch_config import hash_value
    if approved is not True:raise DeploymentError("Explicit transfer approval required")
    host=local_address(host);drive,parts=destination(path)
    if not parts:raise DeploymentError("Enter the existing game folder, not just a drive")
    if not all(isinstance(v,str) and 0<len(v)<=128 and all(32<=ord(c)<=126 for c in v) for v in (username,password)):
        raise DeploymentError("Invalid FTP credentials")
    rows=info["files"];src=component(info["source_entry"])
    if info.get("kind")!="single" or len(rows)!=2 or not src.lower().endswith(".xbe"):
        raise DeploymentError("Invalid iterative test pair")
    ini,exe=rows
    expected=hash_value(exe["sha256"]);config=hash_value(ini["sha256"])
    if (exe["path"],ini["path"])!=pair_names(expected,config) or info["launch"]!=exe["path"]:
        raise DeploymentError("Test pair names differ")
    original=hash_value(info["source_sha256"]);root=verify_tree(root,rows)
    items=[((r["path"],),root/r["path"],(root/r["path"]).stat().st_size) for r in rows]
    ftp=None;partial=False;verified=0;uploaded_count=0
    def check():
        if stopped():raise DeploymentError("Transfer cancelled")
    def remote_hash(name,limit):
        h=hashlib.sha256();size=0
        def receive(data):
            nonlocal size
            check();size+=len(data)
            if size>limit:raise DeploymentError("Remote file exceeds expected bounds")
            h.update(data)
        ftp.retrbinary("RETR "+name,receive,blocksize=65536)
        return h.hexdigest(),size
    def listing():
        result={}
        for line in ftp.nlst():
            if not isinstance(line,str) or "\r" in line or "\n" in line:raise DeploymentError("Invalid FTP listing")
            name=line.replace("\\","/").rstrip("/").rsplit("/",1)[-1]
            if name in (".","..",""):continue
            key=name.casefold()
            if key in result:raise DeploymentError("Ambiguous remote filename")
            result[key]=name
        return result
    try:
        check();ftp=ftp_factory();ftp.connect(host,21,timeout=10);ftp.login(username,password);ftp.set_pasv(True)
        if hasattr(ftp,"trust_server_pasv_ipv4_address"):ftp.trust_server_pasv_ipv4_address=False
        enter_destination(ftp,drive,parts)
        names=listing()
        if src.casefold() not in names:raise DeploymentError("Original executable not found in selected game folder: "+src)
        progress("Checking installed XBE against original and prior verified deployments…")
        installed=remote_hash(component(names[src.casefold()]),256*1024*1024)[0]
        if installed not in ({original,expected}|(known or {}).get((src.casefold(),original),set())):
            raise DeploymentError("Installed original XBE checksum differs; choose the matching game folder")
        if installed!=original:progress("Recognized installed test executable; original filename will not be changed")
        pending=[]
        for row,(_,file,size) in zip(rows,items):
            name=component(row["path"])
            if name.casefold() in names:
                if remote_hash(component(names[name.casefold()]),max(size,256*1024*1024))!=(row["sha256"],size):
                    raise DeploymentError("Existing test filename has different contents; nothing overwritten: "+name)
                verified+=1
            else:pending.append((row,file,size))
        free=free_bytes(ftp,drive)
        if pending:
            needed=required_bytes([((r["path"],),p,n) for r,p,n in pending])
            if free is not None and free<needed:raise DeploymentError("Insufficient reported drive space")
            if free is None and allow_unknown_space is not True:raise DeploymentError("Confirm sufficient space manually")
            if free is None:progress("Dashboard cannot report free space; proceeding with user-approved transfer.")
        for row,file,size in pending:
            check();name=row["path"]
            if name.casefold() in listing():raise DeploymentError("Remote filename appeared during preparation; refusing overwrite")
            if file.is_symlink() or file.stat().st_size!=size or A.digest(file)!=row["sha256"]:raise DeploymentError("Local changed file differs")
            progress("Uploading changed file: "+name)
            sent=0;h=hashlib.sha256()
            def transferred(chunk):
                nonlocal sent
                check();sent+=len(chunk);h.update(chunk)
            partial=True
            with file.open("rb") as stream:ftp.storbinary("STOR "+name,stream,blocksize=65536,callback=transferred)
            if sent!=size or h.hexdigest()!=row["sha256"] or remote_hash(name,size)!=(row["sha256"],size):
                raise DeploymentError("Uploaded file readback differs: "+name)
            verified+=1;uploaded_count+=1
        if remote_hash(component(names[src.casefold()]),256*1024*1024)[0]!=installed:
            raise DeploymentError("Installed executable changed during transfer")
        return {"remote_path":drive+":\\"+"\\".join(parts),"launch_filename":info["launch"],
                "files_verified":verified,"files_uploaded":uploaded_count,"patched_sha256":expected,"incremental":True}
    except Exception as exc:
        hint=" Partial test pair may remain; do not launch it." if partial else ""
        if isinstance(exc,DeploymentError):raise DeploymentError(str(exc)+hint) from None
        raise DeploymentError("FTP connection, listing or verification failed ("+type(exc).__name__+")."+hint) from None
    finally:
        if ftp is not None:
            try:ftp.close()
            except Exception:pass
