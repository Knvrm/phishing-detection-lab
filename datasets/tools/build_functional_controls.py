"""Generate synthetic functional controls, never scientific benchmarks.
All URLs use reserved example domains. No network access.
"""
from pathlib import Path
import csv, json, hashlib
ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/"datasets/smoke"
SAFE=["Can we meet after work","Here is the agenda for our meeting","Thanks for helping with the project","The lecture starts at noon","I finished the report","Happy birthday","Dinner is ready","Please review the draft","The library closes at six","See you tomorrow"]
BAD=["Verify your password to prevent account suspension","Your account will be deleted unless you confirm your credentials","Send your one-time security code to restore access","Confirm your bank login immediately","Your payment failed enter your card details","Claim your reward by submitting your password","Urgent security alert confirm your account credentials","Your mailbox is locked provide your login","To receive your refund enter your banking password","Your account has been compromised send your verification code"]
CONTEXT=[""," today"," before the deadline"," please"," as soon as possible"]
FIELDS=["id","text","url","label","source","language","group_id","is_synthetic"]
def main():
    OUT.mkdir(parents=True,exist_ok=True)
    report={}
    for kind in ("text","paired"):
        rows=[]
        for label,templates in (("legitimate",SAFE),("phishing",BAD)):
            for i,t in enumerate(templates):
                for j,s in enumerate(CONTEXT):
                    url="" if kind=="text" else ("https://example.org/info" if label=="legitimate" else "https://account-check.example/login")
                    rows.append(dict(id=f"{kind}_{label}_{i}_{j}",text=t+s,url=url,label=label,source="synthetic functional templates v1",language="en",group_id=f"{label}_{i}",is_synthetic=True))
        path=OUT/f"{kind}_functional_100.csv"
        with path.open("w",encoding="utf-8",newline="") as f:
            w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(rows)
        report[path.name]={"rows":len(rows),"sha256":hashlib.sha256(path.read_bytes()).hexdigest()}
    print(json.dumps(report,indent=2))
if __name__=="__main__":main()
