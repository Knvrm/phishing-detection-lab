"""Local candidate preparation; source labels are provisional, not manual review."""
import csv, json, re, zipfile, hashlib
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from build_text_controls import norm, sha, ROOT
import pandas as pd

def main():
    nus=ROOT/"datasets/raw/nus/nus_sms.zip"
    imc=ROOT/"datasets/raw/imc2025/dataset.csv"
    history=[ROOT/"datasets/raw/training"/n for n in ("text_dataset_combined_final.csv","smishing_dataset.csv","Phishing_Email.csv")]
    historical=set()
    for p in history:
        d=pd.read_csv(p,keep_default_na=False)
        col=next(c for c in d.columns if c.strip().lower() in ("text","email text","message_text"))
        historical.update(d[col].map(norm))
    counts=Counter()
    languages=Counter()
    categories=Counter()
    rows=[]
    seen=set()
    url=re.compile(r"https?://|www\.|\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b|\burl_token\b|\[url\]|<url>",re.I)
    def add(source,i,t,label,group):
        counts[source+"_input"]+=1
        t=t.strip()
        if not t or not re.search(r"[A-Za-z]",t):
            counts[source+"_empty_or_nonlatin"]+=1
            return
        if url.search(t):
            counts[source+"_url_or_marker"]+=1
            return
        k=norm(t)
        if k in historical:
            counts[source+"_historical_overlap"]+=1
            return
        if (source,k) in seen:
            counts[source+"_duplicate"]+=1
            return
        seen.add((source,k))
        rows.append(dict(id=f"{source}-{i}",text=t,url="",label="needs_review",source=source,language="en",group_id=group or hashlib.sha256(k.encode()).hexdigest(),is_synthetic=False,proposed_label=label))
        counts[source+"_candidate"]+=1
    with zipfile.ZipFile(nus) as z:
        names=[n for n in z.namelist() if n.lower().endswith(".xml")]
        if len(names)!=1: raise ValueError("Expected one XML file")
        with z.open(names[0]) as f:
            root=ET.parse(f).getroot()
        for i,m in enumerate(root.iter("message")):
            t=m.find("text")
            uid=m.findtext(".//userID") or m.findtext(".//srcNumber") or ""
            group=hashlib.sha256(uid.encode()).hexdigest() if uid.strip() else ""
            add("NUS",i,"".join(t.itertext()) if t is not None else "","legitimate",group)
    with imc.open(encoding="utf-8-sig",newline="") as f:
        for i,r in enumerate(csv.DictReader(f)):
            lang=r["language"].strip().lower()
            languages[lang]+=1
            if lang not in ("en","eng","english"): continue
            categories[r["scam_type"]]+=1
            add("IMC2025",i,r["text"],"phishing","")
    out=ROOT/"datasets/local_review"
    out.mkdir(parents=True,exist_ok=True)
    path=out/"nus_imc_candidates.csv"
    cols=["id","text","url","label","source","language","group_id","is_synthetic","proposed_label"]
    with path.open("w",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    report=dict(counts=dict(counts),imc_languages=dict(languages),imc_categories=dict(categories),hashes={p.name:sha(p) for p in [nus,imc,*history,path]},limitations="Proposed labels only; NUS legitimacy and English not individually verified; IMC may include non-phishing scams and removed URLs; near duplicates, privacy, source bias and cross-task overlap remain. No final split produced.")
    (out/"nus_imc_audit.json").write_text(json.dumps(report,indent=2,ensure_ascii=True),encoding="utf-8")
    print(json.dumps(report,indent=2,ensure_ascii=True))
if __name__=="__main__": main()
