from pathlib import Path
import hashlib
import pytest
from xbetune.replacement_deploy import replace,relpath
from xbetune.xbox_deploy import DeploymentError

def h(b):return hashlib.sha256(b).hexdigest()

class FTP:
    def __init__(self):
        self.files={"default.xbe":b"original","xbetune.ini":b"previous"};self.dirs=set();self.loc="/F/Game";self.fail=False
    def connect(self,*a,**k):pass
    def login(self,*a):pass
    def set_pasv(self,*a):pass
    def close(self):pass
    def sendcmd(self,*a):return "200 1000000000 bytes free"
    def cwd(self,p):
        if p=="XBETune Library" and p not in self.dirs:
            import ftplib
            raise ftplib.error_perm("550 missing")
        self.loc=p if p.startswith("/") else self.loc+"/"+p
    def pwd(self):return self.loc
    def nlst(self):return sorted({p.split("/")[0] for p in self.files}|{p.split("/")[0] for p in self.dirs})
    def mkd(self,n):
        assert n not in self.dirs
        self.dirs.add(n)
    def storbinary(self,cmd,f,blocksize,callback):
        b=f.read();callback(b);self.files[cmd[5:]]=b
    def retrbinary(self,cmd,callback,blocksize):callback(self.files[cmd[5:]])
    def rename(self,a,b):
        assert b not in self.files
        if self.fail and b=="default.xbe":raise RuntimeError("lost reply")
        self.files[b]=self.files.pop(a)

def run(tmp_path,ftp,patch=b"test",host="192.168.1.20",**kw):
    tmp_path.mkdir(parents=True,exist_ok=True)
    x=tmp_path/"new.xbe";x.write_bytes(patch)
    ini=tmp_path/"new.ini";ini.write_bytes(b"metadata")
    rows=[{"path":"xbetune.ini","file":ini,"sha256":h(b"metadata"),"source_sha256":None},{"path":"default.xbe","file":x,"sha256":h(patch),"source_sha256":h(b"original")}]
    return replace(rows,tmp_path/"backups",h(b"original"),h(patch),"default.xbe",host,"xbox","xbox","F:/Game",approved=True,ftp_factory=lambda:ftp,**kw)

def test_verified_backup_and_successive_tests(tmp_path):
    ftp=FTP();result=run(tmp_path,ftp)
    p=Path(result["backup_local"])
    assert (p/"old/default.xbe").read_bytes()==b"original"
    assert (p/"old/xbetune.ini").read_bytes()==b"previous"
    assert ftp.files["default.xbe"]==b"test"
    assert any(k.endswith("/old/default.xbe") and v==b"original" for k,v in ftp.files.items())
    result=run(tmp_path,ftp,b"second")
    assert (Path(result["backup_local"])/"old/default.xbe").read_bytes()==b"test"
    assert ftp.files["default.xbe"]==b"second"
    assert result["backup_remote"].startswith("F:\\Game\\XBETune Library\\xtb-")
    assert {v.split("/")[0] for v in ftp.dirs}=={"XBETune Library"}

def test_wrong_source_and_fatx_refused(tmp_path):
    ftp=FTP();ftp.files["default.xbe"]=b"wrong"
    with pytest.raises(DeploymentError,match="checksum differs"):run(tmp_path,ftp)
    assert ftp.files["default.xbe"]==b"wrong" and not ftp.dirs
    with pytest.raises(DeploymentError):relpath("a"*43+".xbe")

def test_ambiguous_rename_keeps_local_backup(tmp_path):
    ftp=FTP();ftp.fail=True
    with pytest.raises(DeploymentError,match="manual recovery"):run(tmp_path,ftp)
    assert next((tmp_path/"backups").glob("*/old/default.xbe")).read_bytes()==b"original"

def test_new_session_and_changed_ip_migrate_old_receipt(tmp_path):
    from xbetune.replacement_deploy import known_receipts,history_location
    sessions=tmp_path/"automatic-tests";first=sessions/"first";second=sessions/"second"
    ftp=FTP()
    # Simulate the old application's session-local receipt format/location.
    result=run(first,ftp)
    old=Path(result["backup_local"])
    dest=first/"deployment-backups"/old.name;dest.parent.mkdir();old.rename(dest)
    _,history=history_location(second)
    result=run(second,ftp,b"second",host="192.168.1.77",sessions=sessions,history=history)
    assert ftp.files["default.xbe"]==b"second"
    assert (Path(result["backup_local"])/"old/default.xbe").read_bytes()==b"test"
    assert len(list((history/h(b"original")).glob("xtb-*.json")))==2
    import shutil
    shutil.rmtree(sessions)
    result=run(sessions/"third",ftp,b"third",sessions=sessions,history=history)
    assert ftp.files["default.xbe"]==b"third"
    assert (Path(result["backup_local"])/"old/default.xbe").read_bytes()==b"second"
    assert h(b"test") in known_receipts(tmp_path/"missing",h(b"original"),history=history)[("default.xbe",h(b"original"))]

def test_failed_receipts_wrong_source_and_member_never_authorize(tmp_path):
    import json
    from xbetune.replacement_deploy import known_receipts
    ftp=FTP();r=run(tmp_path/"one",ftp)
    p=Path(r["backup_local"])/"receipt.json";v=json.loads(p.read_text())
    root=tmp_path/"one"/"backups"
    assert not known_receipts(root,h(b"different"))
    v["status"]="recovery_required";p.write_text(json.dumps(v))
    assert not known_receipts(root,h(b"original"))
    v["status"]="complete";v["files"][-1]["path"]="other.xbe";p.write_text(json.dumps(v))
    known=known_receipts(root,h(b"original"))
    assert ("default.xbe",h(b"original")) not in known
    assert h(b"test") in known[("other.xbe",h(b"original"))]

def test_already_installed_exact_candidate_without_history(tmp_path):
    ftp=FTP();ftp.files["default.xbe"]=b"test";ftp.files["xbetune.ini"]=b"metadata"
    r=run(tmp_path,ftp)
    assert r["files_uploaded"]==0 and not ftp.dirs

def test_unknown_binary_still_refused_across_sessions(tmp_path):
    ftp=FTP();history=tmp_path/"history"
    run(tmp_path/"first",ftp,history=history)
    ftp.files["default.xbe"]=b"unrecognized"
    with pytest.raises(DeploymentError,match="Installed SHA-256"):
        run(tmp_path/"second",ftp,b"second",history=history)
    assert ftp.files["default.xbe"]==b"unrecognized"
