"""Fetch shared reports for maintainer triage. No automatic writes."""
import json,sys,urllib.request,os
from xbetune.reports import parse_issue,aggregate,advice
def main():
    reports=[]
    for page in range(1,101):
        url=f"https://api.github.com/repos/JayYardley/XBETune/issues?state=all&per_page=100&page={page}"
        headers={"Accept":"application/vnd.github+json","User-Agent":"XBETune-report-dashboard"}
        token=os.environ.get("GH_TOKEN")
        if token:headers["Authorization"]="Bearer "+token
        with urllib.request.urlopen(urllib.request.Request(url,headers=headers),timeout=20) as f:items=json.load(f)
        for issue in items:
            if "pull_request" in issue:continue
            r=parse_issue(issue)
            if r:reports.append({**r,"investigations":advice(r)})
        if len(items)<100:break
    print(json.dumps({"summary":aggregate(reports),"reports":reports},indent=2))
if __name__=="__main__":main()
