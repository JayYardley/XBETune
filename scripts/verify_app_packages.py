"""Exercise the real split artifacts through the updater staging contract.

Network is intentionally mocked with exact CI-produced bytes; the separate
frozen tool-download step already tests external network transport.
"""
import argparse,os,sys,tempfile,subprocess,zipfile,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from xbetune import app_updates as U

class Response:
    def __init__(self,path):self.stream=path.open("rb")
    def geturl(self):return "https://github.com/JayYardley/XBETune"
    def __enter__(self):return self
    def __exit__(self,*_):self.stream.close()
    def read(self,n=-1):return self.stream.read(n)

def verify(dist):
    dist=Path(dist).resolve()
    with tempfile.TemporaryDirectory(prefix="xbt-updates-") as temp:
        root=Path(temp)/"apps";tag="v0.6.2-debug.1"
        for app in U.APPS:
            p=dist/U.asset_name(app)
            with zipfile.ZipFile(p) as z:m=json.loads(z.read(app+"/BUILD-IDENTITY.json"))
            row={"asset":p.name,"size":p.stat().st_size,"sha256":U.digest(p),"revision":m["development_revision"],"commit":m["commit"]}
            release={"tag_name":tag,"assets":[{"name":p.name,"size":row["size"],"digest":"sha256:"+row["sha256"],"id":1,"state":"uploaded","browser_download_url":U.BASE+tag+"/"+p.name}]}
            previous=root/app/"previous";previous.mkdir(parents=True);(previous/"keep.txt").write_text("preserved")
            folder=U.install(app,release,row,root=root,opener=lambda *a,**k:Response(p))
            assert U.selected(app,root)[0]==folder
            assert (previous/"keep.txt").read_text()=="preserved"
            env=dict(os.environ,QT_QPA_PLATFORM="offscreen",PYINSTALLER_RESET_ENVIRONMENT="1")
            subprocess.run([str(folder/(app+".exe")),"--self-test"],cwd=folder,env=env,timeout=90,check=True)
            print(app,"staged, selected and started from independent ZIP",flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--dist",type=Path,required=True)
    verify(p.parse_args().dist)
