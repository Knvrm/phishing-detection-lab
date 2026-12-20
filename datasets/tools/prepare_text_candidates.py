"""Prepare local text candidates from Scam-Shield, without treating spam as phishing.
Input must be obtained and licensed by the project owner. No network access.
"""
import argparse, hashlib, json, re
from pathlib import Path
import pandas as pd
ROOT=Path(__file__).resolve().parents[2]
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--input",type=Path,default=ROOT/"datasets/raw/scam_shield/test.csv")
    p.add_argument("--source-url",required=True)
    p.add_argument("--license",required=True)
    a=p.parse_args()
    raw=pd.read_csv(a.input,keep_default_na=False)
    if not {"text","label"}<=set(raw.columns): raise ValueError("Expected text,label")
    df=raw[["text","label"]].copy()
    df["original_label"]=df.label.astype(str).str.strip().str.lower()
    df["text"]=df.text.astype(str).str.strip()
    # Exclude URL-bearing messages rather than alter their semantics.
    df=df[df.text.ne("") & ~df.text.str.contains(r"(?i)https?://|www\.",regex=True)].copy()
    df["key"]=df.text.map(lambda s:re.sub(r"\s+"," ",s.casefold()).strip())
    conflicts=df.groupby("key").original_label.nunique()
    df=df[~df.key.isin(conflicts[conflicts>1].index)].drop_duplicates("key").copy()
    # Scam is a broader class; keep original labels, require human phishing review.
    df=df[df.original_label.isin(["safe","scam","spam"])].copy()
    df["id"]=df.key.map(lambda s:"scamshield_"+hashlib.sha256(s.encode()).hexdigest()[:24])
    df["label"]=df.original_label.map({"safe":"legitimate","scam":"needs_review","spam":"spam"})
    df["url"]=""
    df["source"]="Scam-Shield"
    df["language"]=""
    df["group_id"]=df.id
    df["is_synthetic"]=""
    out=ROOT/"datasets/processed/text"
    out.mkdir(parents=True,exist_ok=True)
    path=out/"text_scamshield_review.csv"
    df[["id","text","url","label","source","language","group_id","is_synthetic","original_label"]].to_csv(path,index=False)
    report={"source_url":a.source_url,"license_declared":a.license,"input_sha256":hashlib.sha256(a.input.read_bytes()).hexdigest(),"raw_rows":len(raw),"candidate_rows":len(df),"classes":df.label.value_counts().to_dict(),"output_sha256":hashlib.sha256(path.read_bytes()).hexdigest(),"status":"review only; not lab-ready; verify privacy, language, phishing labels, training overlap and near duplicates"}
    (out/"text_scamshield_audit.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report,indent=2))
if __name__=="__main__":main()
