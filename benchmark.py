"""A deterministic synthetic rule fixture benchmark; not a real-world security accuracy measure."""
import argparse,json,time
from pathlib import Path
from engine import report
from scanner import RULES

CASES=[
 ("plain.py","print('hello')\n",set()),
 ("credential.py",'api_key = "NOT-REAL-DEMO-KEY-123456"\n',{"generic-secret"}),
 ("runtime.py",'import os\napi_key=os.getenv("API_KEY")\n',set()),
 ("placeholder.py",'api_key="your_placeholder_value"\n',set()),
 ("key.txt","-----BEGIN PRIVATE KEY-----\n",{"private-key"}),
 ("Dockerfile","FROM python:latest\nUSER root\n",{"floating-container-image","container-user-unspecified"}),
 ("Dockerfile","FROM scratch\nUSER 1001\n",set()),
 ("requirements.txt","foo>=1\n",{"dependency-not-pinned"}),
 ("requirements.txt","foo==1.0.0\n",set()),
 ("package-lock.json","{bad-json",{"lockfile-unsupported"}),
 ("Dockerfile","FROM scratch\nUSER 1001\nADD https://example.invalid/file /x\n",{"docker-remote-add"}),
 ("Dockerfile","FROM scratch\nUSER 1001\nENV APP_TOKEN=DEMO-ONLY\n",{"docker-secret-env"}),
]
def main():
    p=argparse.ArgumentParser();p.add_argument("--report",type=Path);p.add_argument("--repeats",type=int,default=50);a=p.parse_args()
    if not 1<=a.repeats<=500:p.error("repeats must be 1–500")
    tp=fp=fn=tn=0;start=time.perf_counter()
    for i in range(a.repeats):
        for path,src,expected in CASES:
            got={f["rule"] for f in report({path:src})["findings"]}
            tp+=len(got&expected);fp+=len(got-expected);fn+=len(expected-got);tn+=len(set(RULES)-expected-got)
    elapsed=time.perf_counter()-start
    r={"fixture_cases":len(CASES),"repeats":a.repeats,"files_scanned":len(CASES)*a.repeats,"true_positive":tp,"false_positive":fp,"false_negative":fn,"true_negative":tn,"fixture_precision":tp/(tp+fp),"fixture_recall":tp/(tp+fn),"seconds":round(elapsed,4),"files_per_second":round(len(CASES)*a.repeats/elapsed,1),"scope":"Designed synthetic fixtures; repeated to exercise deterministic behavior. Not representative of real-world accuracy or production throughput."}
    print(json.dumps(r,indent=2))
    if a.report:a.report.write_text(json.dumps(r,indent=2)+"\n",encoding="utf-8")
    return int(fp!=0 or fn!=0)
if __name__=="__main__":raise SystemExit(main())
