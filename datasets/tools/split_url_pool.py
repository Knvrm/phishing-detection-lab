"""Build deterministic domain-grouped URL validation and test partitions.
Run after audit_url_pool.py --write. Requires pandas and tldextract.
Offline PSL snapshot only, including private suffixes. No URL requests.
"""
from pathlib import Path
import hashlib
import json
from urllib.parse import urlsplit
import pandas as pd
import tldextract

ROOT=Path(__file__).resolve().parents[2]
SRC=ROOT/"datasets/processed/url/url_phiusiil_candidate_pool.csv"
OUT=ROOT/"datasets/splits/url"
extract=tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True, cache_dir=None)
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def group(url):
    host=urlsplit(url).hostname or ""
    x=extract(host)
    return x.top_domain_under_public_suffix or host.lower()
def rank(s):
    return hashlib.sha256(("url-split-v1:"+s).encode()).hexdigest()
def main():
    df=pd.read_csv(SRC,keep_default_na=False)
    assert df.id.is_unique and set(df.label)=={"phishing","legitimate"}
    df["group_id"]=df.url.map(group)
    assert df.group_id.ne("").all()
    # Deterministic group hash assignment; sizes are approximate, not stratified.
    validation=df.group_id.map(lambda g:int(rank(g)[:16],16)%10==0)
    val=df[validation].copy()
    test=df[~validation].copy()
    assert not set(val.group_id)&set(test.group_id)
    OUT.mkdir(parents=True,exist_ok=True)
    report={"input_sha256":digest(SRC),"tldextract_version":tldextract.__version__,"method":"offline PSL including private suffixes; deterministic group hash 10/90","files":{},"limitations":"domain-disjoint between partitions only; campaign and training-domain overlap not audited"}
    for name,part in [("url_validation_full",val),("url_test_full",test)]:
        path=OUT/(name+".csv")
        part.to_csv(path,index=False)
        report["files"][name]={"rows":len(part),"classes":part.label.value_counts().to_dict(),"groups":part.group_id.nunique(),"sha256":digest(path)}
    # Nested balanced test subsets for scale comparisons; never use for tuning.
    for n in (2000,10000,50000):
        parts=[]
        for label in ("phishing","legitimate"):
            p=test[test.label==label].copy()
            if len(p)<n//2: raise ValueError("Insufficient class size")
            p["_rank"]=p.id.map(rank)
            parts.append(p.sort_values("_rank").head(n//2).drop(columns="_rank"))
        part=pd.concat(parts).sort_values("id")
        path=OUT/f"url_test_{n:05d}.csv"
        part.to_csv(path,index=False)
        report["files"][path.stem]={"rows":len(part),"classes":part.label.value_counts().to_dict(),"sha256":digest(path)}
    (OUT/"split_audit.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report,indent=2))
if __name__=="__main__": main()
