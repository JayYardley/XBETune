"""Opt-in transactional replacement of the exact installed game.

FTP is not atomic. Preserve locally verified copies before any remote rename,
then keep the prior installed files in a short, unique remote transaction
directory. Never delete remotely. On failure attempt rollback; unknown state
is explicitly reported and never authorized for launch.
"""
import ftplib,hashlib,json
from pathlib import Path
from uuid import uuid4
from . import auto_pipeline as A
from .xbox_deploy import DeploymentError,local_address,destination,component,enter_destination,free_bytes,required_bytes,ensure_library,LIBRARY
from .patch_config import hash_value

MAX_XBE=256*1024*1024
MAX_INI=4*1024*1024

def relpath(s):
    if not isinstance(s,str) or "\\" in s or ":" in s:raise DeploymentError("Invalid relative filename")
    parts=tuple(component(v) for v in s.split("/"))
    if len(parts)>32:raise DeploymentError("Too many path components")
    return parts

def hashed(data):return hashlib.sha256(data).hexdigest()

def credentials(host,user,password):
    host=local_address(host)
    if not all(isinstance(v,str) and 0<len(v)<=128 and all(32<=ord(c)<=126 for c in v) for v in (user,password)):raise DeploymentError("Invalid FTP credentials")
    return host

def listing(ftp):
    names={}
    for raw in ftp.nlst():
        if not isinstance(raw,str) or "\r" in raw or "\n" in raw:raise DeploymentError("Invalid FTP listing")
        name=raw.replace("\\","/").rstrip("/").rsplit("/",1)[-1]
        if name in ("",".",".."):continue
        if name.casefold() in names:raise DeploymentError("Ambiguous FTP listing")
        names[name.casefold()]=name
    return names

def history_location(folder):
    """Keep durable receipts outside individual automatic-test sessions."""
    sessions=Path(folder).parent
    persistent=(sessions.parent/"deployment-history" if sessions.name.casefold()=="automatic-tests"
                else sessions/".deployment-history")
    return sessions,persistent

def receipt_rows(v,source):
    """Validate a completed transaction before trusting any member digest.
    Exact source plus relative member path is the identity; IP is transport.
    """
    if (not isinstance(v,dict) or v.get("schema")!="xbetune-replacement-v1" or
        v.get("status")!="complete" or v.get("source_sha256")!=source):
        return None
    hash_value(v["bundle_sha256"])
    rows=v["files"]
    if not isinstance(rows,list) or not 1<=len(rows)<=256:return None
    seen=set();result={}
    for row in rows:
        name="/".join(relpath(row["path"])).casefold()
        if name in seen:return None
        seen.add(name)
        src=row.get("source_sha256")
        if not name.endswith(".xbe"):
            if src is not None or not name.endswith(".ini"):return None
            continue
        if row.get("action") not in ("keep","replace"):return None
        original=hash_value(src);before=hash_value(row["before_sha256"]);after=hash_value(row["after_sha256"])
        if (row["action"]=="keep")!=(before==after):return None
        result.setdefault((name,original),set()).add(after)
    return result if result else None

def save_history(history,source,receipt,token):
    if history is None:return
    history=Path(history)
    if not re_token(token) or receipt_rows(receipt,source) is None:raise DeploymentError("Invalid completed deployment receipt")
    dest=history/source
    if history.is_symlink() or dest.is_symlink():raise DeploymentError("Linked deployment history")
    dest.mkdir(parents=True,exist_ok=True)
    p=dest/(token+".json")
    if p.is_symlink():raise DeploymentError("Linked deployment receipt")
    A.atomic(p,receipt)

def re_token(token):
    import re
    return isinstance(token,str) and re.fullmatch(r"xtb-[a-f0-9]{16}",token) is not None

def known_receipts(root,source,*,sessions=None,history=None,stopped=lambda:False):
    """Recognize exact hashes from complete receipts across sessions and IPs.
    Import legacy receipts lazily; no global mutable index or credentials.
    """
    source=hash_value(source);root=Path(root);known={}
    candidates=[(p,p.parent.name) for p in root.glob("xtb-*/receipt.json")]
    if sessions is not None and Path(sessions).is_dir() and not Path(sessions).is_symlink():
        for session in Path(sessions).iterdir():
            if stopped():raise DeploymentError("Transfer cancelled")
            if session.is_symlink() or not session.is_dir():continue
            backups=session/"deployment-backups"
            if backups==root or backups.is_symlink():continue
            candidates.extend((p,p.parent.name) for p in backups.glob("xtb-*/receipt.json"))
    if history is not None:
        directory=Path(history)/source
        if not Path(history).is_symlink() and not directory.is_symlink():
            candidates.extend((p,p.stem) for p in directory.glob("xtb-*.json"))
    for p,token in candidates:
        if stopped():raise DeploymentError("Transfer cancelled")
        try:
            if not re_token(token) or p.is_symlink() or p.parent.is_symlink() or p.stat().st_size>4*1024*1024:continue
            v=json.loads(p.read_text(encoding="utf-8"))
            rows=receipt_rows(v,source)
            if rows is None:continue
            for k,values in rows.items():known.setdefault(k,set()).update(values)
            if p.name=="receipt.json":
                try:save_history(history,source,v,token)
                except (OSError,ValueError):pass # legacy receipt remains usable
        except (OSError,ValueError,KeyError,TypeError,AttributeError):continue
    return known

def deploy_session(folder,s,out,meta,host,user,password,path,**kw):
    c=s["current"];info=c.get("incremental")
    if not info:raise DeploymentError("Replacement requires a verified changed-file test")
    directory=Path(folder)/c["directory"]
    rows=[]
    if info.get("kind")=="single":
        cfg=c["configuration"]
        rows=[{"path":info["source_entry"],"file":out,"source_sha256":info["source_sha256"],"sha256":meta["patched_sha256"]}]
        launch=info["source_entry"]
    elif info.get("kind")=="linked":
        cfg=meta["configuration"]
        # Include unchanged members: an earlier replacement may have modified
        # them, but the current isolated test explicitly needs the original.
        from .multi_game import safe
        rows=[{"path":r["path"],"file":safe(directory/"game",r["path"]),"source_sha256":r["source_sha256"],"sha256":r["patched_sha256"]} for r in meta["members"]]
        launch=next(r["path"] for r in rows if r["path"].casefold()=="default.xbe")
    else:raise DeploymentError("Unsupported changed-file manifest")
    from .incremental_output import static_config
    static_config(directory,cfg)
    rows.insert(0,{"path":cfg["name"],"file":directory/cfg["name"],"sha256":cfg["sha256"],"source_sha256":None})
    sessions,history=history_location(folder)
    return replace(rows,Path(folder)/"deployment-backups",s["source_sha256"],c["sha256"],launch,host,user,password,path,sessions=sessions,history=history,**kw)

def replace(rows,root,source,bundle,launch,host,user,password,path,*,approved=False,allow_unknown_space=False,progress=lambda t:None,stopped=lambda:False,ftp_factory=ftplib.FTP,sessions=None,history=None):
    if approved is not True:raise DeploymentError("Explicit replacement approval required")
    host=credentials(host,user,password);drive,parts=destination(path)
    if not parts:raise DeploymentError("Select an existing game folder, not a drive")
    root=Path(root);source=hash_value(source);bundle=hash_value(bundle)
    remote=drive+":\\"+"\\".join(parts);scope=hashed((host+"|"+remote.casefold()+"|"+source).encode())
    if root.is_symlink():raise DeploymentError("Linked backup folder")
    progress("Checking deployment history from previous testing sessions…")
    known=known_receipts(root,source,sessions=sessions,history=history,stopped=stopped)
    token="xtb-"+uuid4().hex[:16];component(token)
    local=root/token;seen=set();checked=[]
    txn=LIBRARY+"/"+token
    remote_txn=remote+"\\"+LIBRARY+"\\"+token
    if not 1<=len(rows)<=256:raise DeploymentError("Unsupported replacement file count")
    for r in rows:
        rel=relpath(r["path"]);key="/".join(rel).casefold();file=Path(r["file"]);sha=hash_value(r["sha256"]);src=r.get("source_sha256")
        if key in seen:raise DeploymentError("Case-insensitive replacement collision")
        seen.add(key)
        is_xbe=rel[-1].lower().endswith(".xbe")
        if is_xbe:src=hash_value(src)
        elif src is not None or len(rel)!=1 or not rel[-1].lower().endswith(".ini"):raise DeploymentError("Only XBE and matching INI replacement is supported")
        limit=MAX_XBE if is_xbe else MAX_INI
        if file.is_symlink() or not file.is_file() or file.stat().st_size>limit or A.digest(file)!=sha:raise DeploymentError("Local test file identity changed")
        # Conservative total path bound, including the backup and staging paths.
        if len(remote_txn)+len("/".join(rel))+12>240:raise DeploymentError("FATX path too long for a safe backup")
        checked.append((rel,file,sha,src,limit))
    if launch.casefold() not in seen or not launch.lower().endswith(".xbe"):raise DeploymentError("Launch executable is absent")
    root.mkdir(parents=True,exist_ok=True);local.mkdir()
    receipt={"schema":"xbetune-replacement-v1","scope":scope,"source_sha256":source,"bundle_sha256":bundle,"remote_path":remote,"backup_remote":remote_txn,"status":"preparing","files":[]}
    def save():A.atomic(local/"receipt.json",receipt)
    def complete():
        receipt["status"]="complete";save()
        try:save_history(history,source,receipt,token)
        except (OSError,ValueError):
            progress("Installed files verified; durable history could not be saved. Local transaction receipt retained.")
    save()
    ftp=None;base=None;mutations=[];remote_created=False
    def check():
        if stopped():raise DeploymentError("Replacement cancelled")
    def actual(rel):
        # Resolve each component case-insensitively without trusting NLST paths.
        ftp.cwd(base)
        try:
            for p in rel[:-1]:
                names=listing(ftp)
                if p.casefold() not in names:raise DeploymentError("Installed directory missing: "+p)
                ftp.cwd(component(names[p.casefold()]))
            return listing(ftp).get(rel[-1].casefold())
        finally:ftp.cwd(base)
    def read(name,limit,*,file=None,cancellable=True):
        h=hashlib.sha256();n=0
        def consume(chunk):
            nonlocal n
            if cancellable:check()
            n+=len(chunk)
            if n>limit:raise DeploymentError("Remote file exceeds supported bounds")
            h.update(chunk)
            if file:file.write(chunk)
        ftp.retrbinary("RETR "+name,consume,blocksize=65536)
        return h.hexdigest(),n
    made=set()
    def mkdirs(parts_):
        for i in range(1,len(parts_)+1):
            p="/".join(parts_[:i])
            if p not in made:ftp.mkd(p);made.add(p)
    def put(name,file,sha,size):
        check()
        with file.open("rb") as f:
            ftp.storbinary("STOR "+name,f,blocksize=65536,callback=lambda chunk:check())
        if read(name,size)!=(sha,size):raise DeploymentError("Staged file readback differs")
    try:
        check();ftp=ftp_factory();ftp.connect(host,21,timeout=10);ftp.login(user,password);ftp.set_pasv(True)
        if hasattr(ftp,"trust_server_pasv_ipv4_address"):ftp.trust_server_pasv_ipv4_address=False
        enter_destination(ftp,drive,parts);base=ftp.pwd()
        # Back up everything that will be touched locally before remote mutation.
        work=[]
        for rel,file,sha,src,limit in checked:
            check();name="/".join(rel);found=actual(rel)
            old=None;oldname=None
            if found is not None:
                oldname="/".join((*rel[:-1],component(found)))
                backup=local/"old"/Path(*rel);backup.parent.mkdir(parents=True,exist_ok=True)
                progress("Backing up installed file: "+name)
                with backup.open("xb") as f:old,size=read(oldname,limit,file=f)
                if A.digest(backup)!=old:raise DeploymentError("Local backup verification failed")
                if src is not None:
                    if old not in ({src,sha}|known.get((name.casefold(),src),set())):
                        raise DeploymentError("Installed XBE checksum differs from the original or any recognized prior deployment: "+name+". Installed SHA-256: "+old+"; original SHA-256: "+src+". Choose the matching game or restore its original executable")
                    if old!=src:progress("Recognized existing test executable: "+name)
            elif src is not None:raise DeploymentError("Installed executable missing: "+name)
            row={"path":name,"source_sha256":src,"before_sha256":old,"after_sha256":sha,"old_name":oldname,"action":"keep" if old==sha else "replace" if old else "add"}
            receipt["files"].append(row);save()
            if old!=sha:work.append((rel,file,sha,old,oldname,limit))
        if not work:
            complete()
            return {"remote_path":remote,"launch_filename":launch,"patched_sha256":bundle,"files_verified":len(checked),"files_uploaded":0,"replacement":True,"backup_local":str(local),"backup_remote":"No replacement needed"}
        free=free_bytes(ftp,drive);need=required_bytes([(r,p,p.stat().st_size) for r,p,*_ in work])
        if free is None and not allow_unknown_space:raise DeploymentError("Confirm sufficient drive space manually")
        if free is None:progress("Dashboard cannot report free space; proceeding with user-approved transfer.")
        if free is not None and free<need:raise DeploymentError("Insufficient free space for staged files")
        ensure_library(ftp,drive,parts)
        # MKD must succeed for the unique transaction; never reuse one.
        ftp.mkd(txn);made.update((LIBRARY,txn));remote_created=True
        for rel,file,sha,old,oldname,limit in work:
            mkdirs((LIBRARY,token,"new",*rel[:-1]));mkdirs((LIBRARY,token,"old",*rel[:-1]));mkdirs((LIBRARY,token,"failed",*rel[:-1]))
            name="/".join((LIBRARY,token,"new",*rel))
            progress("Staging test file: "+"/".join(rel));put(name,file,sha,file.stat().st_size)
        receipt["status"]="staged";save()
        # Revalidate every affected file immediately before moving it. Move
        # originals into backup tree first, then install staged replacements.
        for rel,file,sha,old,oldname,limit in work:
            check();name="/".join(rel)
            found=actual(rel)
            if old is None:
                if found is not None:raise DeploymentError("Destination appeared during preparation")
            else:
                if found is None or read(oldname,limit)[0]!=old:raise DeploymentError("Installed file changed during preparation")
            held="/".join((LIBRARY,token,"old",*rel));stage="/".join((LIBRARY,token,"new",*rel))
            state={"name":name,"oldname":oldname,"held":held,"stage":stage,"failed":"/".join((LIBRARY,token,"failed",*rel)),"old":old,"new":sha,"limit":limit,"moved":False,"installed":False}
            mutations.append(state);receipt["status"]="committing";save()
            if old is not None:
                # Set intent before command: a dropped reply is ambiguous.
                state["moved"]=None;ftp.rename(oldname,held);state["moved"]=True
                if read(held,limit)[0]!=old:raise DeploymentError("Remote backup verification failed")
            check()
            if actual(rel) is not None:raise DeploymentError("Destination unexpectedly exists")
            state["installed"]=None;ftp.rename(stage,name);state["installed"]=True
            if read(name,limit)[0]!=sha:raise DeploymentError("Installed file verification failed")
        for rel,file,sha,src,limit in checked:
            check()
            found=actual(rel)
            if found is None or read("/".join((*rel[:-1],component(found))),limit)[0]!=sha:raise DeploymentError("Final installed file identity differs")
        complete()
        return {"remote_path":remote,"launch_filename":launch,"patched_sha256":bundle,"files_verified":len(checked),"files_uploaded":len(work),"replacement":True,"backup_local":str(local),"backup_remote":remote_txn+"\\old"}
    except Exception as exc:
        restored=True
        if mutations:
            progress("Transfer failed; attempting to restore previous files…")
            for m in reversed(mutations):
                try:
                    if m["installed"] is None or m["moved"] is None:raise DeploymentError("Ambiguous rename reply")
                    if m["installed"]:
                        if read(m["name"],m["limit"],cancellable=False)[0]!=m["new"]:raise DeploymentError("New file changed")
                        ftp.rename(m["name"],m["failed"])
                    if m["moved"]:
                        if actual(relpath(m["name"])) is not None:raise DeploymentError("Rollback destination occupied")
                        if read(m["held"],m["limit"],cancellable=False)[0]!=m["old"]:raise DeploymentError("Backup changed")
                        ftp.rename(m["held"],m["oldname"])
                        if read(m["oldname"],m["limit"],cancellable=False)[0]!=m["old"]:raise DeploymentError("Rollback verification failed")
                    elif actual(relpath(m["name"])) is not None and m["old"] is None:raise DeploymentError("New file remains")
                except Exception:restored=False
        receipt["status"]="rolled_back" if mutations and restored else "recovery_required" if mutations else "not_installed"
        save()
        detail=str(exc) if isinstance(exc,DeploymentError) else type(exc).__name__
        raise DeploymentError(detail+(". Previous files restored." if mutations and restored else ". Do not launch: manual recovery may be required." if mutations else ". No installed files were intentionally replaced.")+" PC backup: "+str(local)+(" · Xbox transaction: "+remote_txn if remote_created else "")) from None
    finally:
        if ftp is not None:
            try:ftp.close()
            except Exception:pass
