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

def run(tmp_path,ftp,patch=b"test"):
    x=tmp_path/"new.xbe";x.write_bytes(patch)
    ini=tmp_path/"new.ini";ini.write_bytes(b"metadata")
    rows=[{"path":"xbetune.ini","file":ini,"sha256":h(b"metadata"),"source_sha256":None},{"path":"default.xbe","file":x,"sha256":h(patch),"source_sha256":h(b"original")}]
    return replace(rows,tmp_path/"backups",h(b"original"),h(patch),"default.xbe","192.168.1.20","xbox","xbox","F:/Game",approved=True,ftp_factory=lambda:ftp)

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
