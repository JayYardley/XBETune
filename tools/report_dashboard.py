"""Fetch public report issues and produce a bounded read-only investigation index."""
import argparse,json,urllib.request,os
from xbetune.reports import parse_issue_reports,read_reports
from xbetune.report_triage import build

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--local",help="Optional local report directory")
    parser.add_argument("--offline",action="store_true",help="Do not fetch GitHub issues")
    args=parser.parse_args()
    reports=read_reports(args.local) if args.local else []
    truncated=False
    if not args.offline:
        for page in range(1,101):
            url=f"https://api.github.com/repos/JayYardley/XBETune/issues?state=all&per_page=100&page={page}"
            headers={"Accept":"application/vnd.github+json","User-Agent":"XBETune-report-dashboard"}
            token=os.environ.get("GH_TOKEN")
            if token:headers["Authorization"]="Bearer "+token
            with urllib.request.urlopen(urllib.request.Request(url,headers=headers),timeout=20) as f:raw=f.read(8*1024*1024+1)
            if len(raw)>8*1024*1024:raise ValueError("Issue page exceeds supported size")
            items=json.loads(raw)
            if not isinstance(items,list):raise ValueError("Unexpected GitHub response")
            for issue in items:
                if isinstance(issue,dict) and "pull_request" not in issue:reports.extend(parse_issue_reports(issue))
            if len(reports)>=10000:truncated=True;break
            if len(items)<100:break
        else:truncated=True
    result=build(reports);result["issue_fetch_truncated"]=truncated
    print(json.dumps(result,indent=2,sort_keys=True))
if __name__=="__main__":main()
