"""Offline URL dataset audit and candidate pool builder. Run from repository root.
Requires pandas and pyarrow. Never opens URLs. Does not overwrite legacy files.
"""
import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "datasets/legacy/benchmark_v1/datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv"
TRAIN = [ROOT / p for p in ("ml/data/url_dataset.csv", "ml/data/phishing_client_final_35features.parquet", "ml/data/phishing_own_features.parquet")]
OUT = ROOT / "datasets/processed/url"

def key(value):
    s = str(value).strip().replace("&amp;", "&")
    try:
        p = urlsplit(s)
        if p.scheme.lower() not in ("http", "https") or not p.hostname:
            return ""
        host = p.hostname.lower()
        if ":" in host:
            host = "[" + host + "]"
        port = p.port
        if port and (p.scheme.lower(), port) not in (("http",80),("https",443)):
            host += ":" + str(port)
        if p.username is not None:
            host = p.netloc.rsplit("@",1)[0] + "@" + host
        return urlunsplit((p.scheme.lower(),host,p.path or "/",p.query,""))
    except ValueError:
        return ""

def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024*1024), b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="Write candidate pool and audit JSON")
    args = parser.parse_args()
    raw = pd.read_csv(RAW, usecols=lambda c: c.strip().lower() in ("url","label"))
    raw.columns = raw.columns.str.strip().str.lower()
    df = pd.DataFrame({"url":raw.url.fillna("").astype(str).str.strip(), "label":pd.to_numeric(raw.label,errors="coerce").map({0:"phishing",1:"legitimate"})})
    df["key"] = df.url.map(key)
    valid = df[df.key.ne("") & df.label.notna()].copy()
    conflict = valid.groupby("key").label.nunique()
    conflicts = set(conflict[conflict>1].index)
    clean = valid[~valid.key.isin(conflicts)].drop_duplicates("key").copy()
    train_keys = set()
    sources = []
    for path in TRAIN:
        if not path.exists():
            raise FileNotFoundError(path)
        if path.suffix == ".parquet":
            train = pd.read_parquet(path, columns=["url"])
        else:
            train = pd.read_csv(path, usecols=lambda c: c.strip().lower()=="url")
        keys = set(train.iloc[:,0].dropna().map(key)) - {""}
        sources.append({"path":str(path.relative_to(ROOT)), "sha256":sha(path), "rows":len(train), "unique_valid_keys":len(keys), "candidate_overlap":int(clean.key.isin(keys).sum())})
        train_keys.update(keys)
    pool = clean[~clean.key.isin(train_keys)].copy()
    report = {"source_sha256":sha(RAW),"raw_rows":len(raw),"invalid_rows":len(raw)-len(valid),"conflicting_keys":len(conflicts),"conflicting_rows":int(valid.key.isin(conflicts).sum()),"duplicate_rows_removed":len(valid)-int(valid.key.isin(conflicts).sum())-len(clean),"training_sources":sources,"overlap_removed":len(clean)-len(pool),"remaining":len(pool),"class_counts":pool.label.value_counts().to_dict(),"status":"candidate_only; actual training lineage and group-disjoint splits not verified"}
    if args.write:
        OUT.mkdir(parents=True,exist_ok=True)
        pool = pool.sort_values("key").reset_index(drop=True)
        pool["id"] = [ "phiusiil_" + hashlib.sha256(k.encode()).hexdigest()[:24] for k in pool.key ]
        pool["text"] = ""
        pool["source"] = "UCI PhiUSIIL 967"
        pool["language"] = ""
        pool["group_id"] = pool.key.map(lambda k:urlsplit(k).hostname)
        pool["is_synthetic"] = False
        path = OUT / "url_phiusiil_candidate_pool.csv"
        pool[["id","text","url","label","source","language","group_id","is_synthetic"]].to_csv(path,index=False,encoding="utf-8")
        report["output_sha256"] = sha(path)
        (OUT / "url_phiusiil_audit.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report,indent=2))

if __name__ == "__main__":
    main()
