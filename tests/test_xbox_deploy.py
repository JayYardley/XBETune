import pytest
from xbetune import xbox_deploy as D
from xbetune.auto_pipeline import digest

class FTP:
    def __init__(self):
        self.files={};self.directories=set();self.commands=[];self.location="/F"
    def connect(self,*a,**kw):pass
    def login(self,*a):pass
    def set_pasv(self,*a):pass
    def sendcmd(self,cmd):return "200 1000000000 bytes free"
    def cwd(self,name):
        if name=="XBETune Library" and name not in self.directories:
            import ftplib
            raise ftplib.error_perm("550 missing")
        self.location=name if name.startswith("/") else self.location+"/"+name
    def pwd(self):return self.location
    def mkd(self,name):
        self.commands.append(("mkdir",name))
        if name in self.directories:raise RuntimeError("exists")
        self.directories.add(name)
    def storbinary(self,cmd,f,blocksize,callback):
        name=cmd[5:];self.commands.append(("upload",name))
        data=f.read();callback(data);self.files[name]=data
    def retrbinary(self,cmd,callback,blocksize):callback(self.files[cmd[5:]])
    def close(self):pass

@pytest.fixture
def game(tmp_path):
    p=tmp_path/"game";p.mkdir()
    (p/"default.xbe").write_bytes(b"test xbe")
    (p/"assets").mkdir();(p/"assets"/"level.dat").write_bytes(b"data")
    return p

def run(game,ftp,**kw):
    return D.deploy(game,"192.168.1.20","xbox","xbox","F",digest(game/"default.xbe"),approved=True,ftp_factory=lambda:ftp,**kw)

def test_transfer_readback_and_xbe_last(game):
    ftp=FTP();r=run(game,ftp)
    assert r["files_verified"]==2 and r["remote_path"].startswith("F:\\XBETune Library\\xbetune-test-")
    assert [v for k,v in ftp.commands if k=="upload"]==["assets/level.dat","default.xbe"]
    assert "password" not in r and "host" not in r
    assert run(game,FTP())["remote_path"]!=r["remote_path"]

def test_mismatch_and_cancellation(game):
    class Bad(FTP):
        def retrbinary(self,cmd,callback,blocksize):callback(b"wrong")
    ftp=Bad()
    with pytest.raises(D.DeploymentError,match="Do not launch"):run(game,ftp)
    assert "default.xbe" not in ftp.files
    with pytest.raises(D.DeploymentError,match="cancelled"):run(game,FTP(),stopped=lambda:True)

def test_reject_unsafe_paths_before_connect(game):
    for host in ("8.8.8.8","192.168.1.3\nUSER x","example.org"):
        with pytest.raises(D.DeploymentError):D.local_address(host)
    (game/("a"*43)).write_bytes(b"x")
    with pytest.raises(D.DeploymentError,match="FATX"):run(game,FTP())

def test_existing_root_refused(game):
    class Existing(FTP):
        def mkd(self,name):raise RuntimeError("exists")
    ftp=Existing()
    with pytest.raises(D.DeploymentError):run(game,ftp)
    assert not ftp.files


def test_space_check_before_creating_directory(game):
    class Small(FTP):
        def sendcmd(self,cmd):return "200 1 bytes free"
    ftp=Small()
    with pytest.raises(D.DeploymentError,match="Insufficient"):run(game,ftp)
    assert not ftp.commands
    class Unknown(FTP):
        def sendcmd(self,cmd):return "200 999"
    ftp=Unknown()
    with pytest.raises(D.DeploymentError,match="unambiguous"):run(game,ftp)
    assert not ftp.commands
    assert run(game,Unknown(),allow_unknown_space=True)["files_verified"]==2


def test_custom_destination_and_incremental_transfer(tmp_path):
    from xbetune.incremental_output import pair_names
    from hashlib import sha256
    class Existing(FTP):
        def nlst(self):return list(self.files)
    ftp=Existing();source=b"original";patch=b"patched";ini=b"static config"
    h=lambda b:sha256(b).hexdigest()
    exe,config=pair_names(h(patch),h(ini))
    ftp.files["default.xbe"]=source
    (tmp_path/exe).write_bytes(patch);(tmp_path/config).write_bytes(ini)
    info={"kind":"single","source_entry":"default.xbe","source_sha256":h(source),"launch":exe,
          "files":[{"path":config,"sha256":h(ini)},{"path":exe,"sha256":h(patch)}]}
    def send():
        return D.deploy_incremental(tmp_path,info,"192.168.1.20","xbox","xbox",r"F:\test\My Game",approved=True,ftp_factory=lambda:ftp)
    r=send()
    assert r["remote_path"]==r"F:\test\My Game" and r["launch_filename"]==exe and r["files_uploaded"]==2
    assert ftp.commands==[("upload",config),("upload",exe)] and ftp.files["default.xbe"]==source
    assert send()["files_uploaded"]==0
    ftp.files[config]=b"conflict";ftp.commands.clear()
    with pytest.raises(D.DeploymentError,match="nothing overwritten"):send()
    assert not ftp.commands
    ftp.files[config]=ini;ftp.files["default.xbe"]=b"wrong original"
    with pytest.raises(D.DeploymentError,match="checksum differs"):send()
    assert not ftp.commands
    for value in (r"F:\..\Games",r"D:\Games",r"F:\Game:bad","F:/a//b"):
        with pytest.raises(D.DeploymentError):D.destination(value)

def test_full_copy_custom_parent(game):
    ftp=FTP()
    r=D.deploy(game,"192.168.1.20","xbox","xbox",r"F:\test",digest(game/"default.xbe"),approved=True,ftp_factory=lambda:ftp)
    assert r["remote_path"].startswith("F:\\test\\XBETune Library\\xbetune-test-")
