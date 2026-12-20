"""Prepare provisional English SMS controls locally; no message contents printed.
Run from repository root. Requires pandas. Source labels retained.
"""
import csv, re, json, hashlib, subprocess, sys
from pathlib import Path
from collections import Counter
ROOT=Path(__file__).resolve().parents[2]
from build_text_controls import norm
URL=re.compile(r"https?://[^\s<>]+|www\.[^\s<>]+|(?<![@\w])(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[^\s<>]*)?",re.I)
def main():
    source=ROOT/"datasets/raw/smishx/dataset.csv"
    history=[ROOT/"datasets/raw/training"/n for n in ("text_dataset_combined_final.csv","smishing_dataset.csv","Phishing_Email.csv")]
    for p in [source,*history]:
        if not p.is_file(): raise SystemExit(f"Missing: {p}")
    out=ROOT/"datasets/local_review"
    out.mkdir(parents=True,exist_ok=True)
    counts=Counter()
    rows=[]
    with source.open(encoding="utf-8-sig",newline="") as f:
        for i,r in enumerate(csv.DictReader(f),1):
            label=r["label"].strip().lower()
            counts["source_"+label]+=1
            if label=="smishing": label="phishing"
            if label not in ("legitimate","phishing"): continue
            text=r["SMS"].strip()
            if not text or not re.search(r"[a-zA-Z]",text): 
                counts["empty_or_no_latin"]+=1
                continue
            urls=[u.rstrip(".,;!?)\"]") for u in URL.findall(text)]
            flag=r["if_URL"].strip()=="1"
            if flag!=bool(urls):
                counts["url_flag_disagreement"]+=1
                continue
            if len(set(urls))>1:
                counts["multiple_urls_excluded"]+=1
                continue
            url=urls[0] if urls else ""
            if url and not url.lower().startswith(("http://","https://")): url="https://"+url
            rows.append(dict(id=f"smishx_{i}",text=text,url=url,label=label,source="SmishX",language="en",group_id=hashlib.sha256(norm(text).encode()).hexdigest(),is_synthetic=False))
            counts[("paired_" if url else "text_")+label]+=1
    path=out/"smishx_candidates.csv"
    with path.open("w",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["id","text","url","label","source","language","group_id","is_synthetic"]);w.writeheader();w.writerows(rows)
    print(json.dumps({"source_sha256":hashlib.sha256(source.read_bytes()).hexdigest(),"counts":dict(counts),"limitations":"English assumed from Latin text, not verified; URL extraction approximate; source provenance, near duplicates, URL training overlap and privacy remain to be audited."},indent=2),flush=True)
    statuses={}
    for kind in ("text","paired"):
        result=subprocess.run([sys.executable,str(ROOT/"datasets/tools/build_text_controls.py"),"--review",str(path),"--history",*map(str,history),"--kind",kind],check=False)
        statuses[kind]=result.returncode
    print(json.dumps({"build_exit_codes":statuses},indent=2))
    if any(statuses.values()): raise SystemExit(1)
if __name__=="__main__":main()
