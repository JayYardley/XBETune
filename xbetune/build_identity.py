"""Package provenance for test reports. A CI commit is not a hardware result."""
import argparse,json,re
from pathlib import Path

def metadata(commit,*,local=False):
    from . import __version__
    from .branding import PRODUCT_NAME
    from .auto_pipeline import DEVELOPMENT_REVISION
    if type(local)!=bool or not isinstance(commit,str) or not (re.fullmatch("[0-9a-f]{40}",commit) or (local and commit=="unknown")):
        raise ValueError("Invalid build commit")
    return {"schema":"xbetune-build-identity-v1","product_name":PRODUCT_NAME,"version":__version__,"development_revision":DEVELOPMENT_REVISION,
            "commit":commit,"build_origin":"local_unverified_source" if local else "ci_checkout",
            "physical_xbox_verified":False,"live_adaptive_verified":False,"feature_complete":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",required=True,type=Path);p.add_argument("--commit",required=True);p.add_argument("--local",action="store_true")
    a=p.parse_args();a.output.write_text(json.dumps(metadata(a.commit,local=a.local),indent=2)+"\n",encoding="utf-8")

if __name__=="__main__":main()
