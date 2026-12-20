"""Local IEEE review manifests. No network, no recipient identifiers in output.
Text may itself contain sensitive information: outputs stay local until reviewed.
Original source labels are not treated as verified phishing labels.
"""
from pathlib import Path
import hashlib,json,re
import pandas as pd
ROOT=Path(__file__).resolve().parents[2]
BASE=ROOT/"datasets/legacy/benchmark_v1"
OUT=ROOT/"datasets/local_review"
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def norm(s):
    return re.sub(r"\s+"," ",str(s).casefold()).strip()
def token(s):
    return hashlib.sha256(str(s).encode()).hexdigest()[:24]
def main():
    OUT.mkdir(parents=True,exist_ok=True)
    mp=BASE/"ieee_messages_clean.csv"
    up=BASE/"ieee_message_urls.csv"
    m=pd.read_csv(mp,usecols=["message_id","message_text_without_urls","label"],keep_default_na=False)
    u=pd.read_csv(up,usecols=["message_id","url_index","url","message_text","label"],keep_default_na=False)
    text=pd.DataFrame({"id":m.message_id.map(lambda x:"ieee_text_"+token(x)),"text":m.message_text_without_urls.str.strip(),"url":"","original_label":m.label,"group_id":m.message_id.map(token)})
    pair=pd.DataFrame({"id":[ "ieee_pair_"+token(str(a)+":"+str(b)) for a,b in zip(u.message_id,u.url_index)],"text":u.message_text.str.strip(),"url":u.url.str.strip(),"original_label":u.label,"group_id":u.message_id.map(token)})
    report={"inputs":{mp.name:sha(mp),up.name:sha(up)},"files":{},"status":"local review only; not benchmark; language, privacy, labels, near duplicates and training overlap unverified"}
    for name,df in [("text_ieee_review",text),("paired_ieee_review",pair)]:
        df=df[df.text.ne("")].copy()
        if name.startswith("paired"): df=df[df.url.ne("")].copy()
        df["_key"]=df.text.map(norm)+"\x1f"+df.url
        df=df.drop_duplicates("_key").drop(columns="_key")
        df["label"]="needs_review"
        df["source"]="IEEE SP 2024 SMS Phishing"
        df["language"]=""
        df["is_synthetic"]=False
        df["review_notes"]=""
        path=OUT/(name+".csv")
        df[["id","text","url","label","source","language","group_id","is_synthetic","original_label","review_notes"]].to_csv(path,index=False)
        report["files"][name]={"rows":len(df),"sha256":sha(path)}
    (OUT/"ieee_review_audit.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report,indent=2))
if __name__=="__main__":main()
