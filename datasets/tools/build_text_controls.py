"""Build controls from manually reviewed local CSVs. No network.
Input review CSVs must have canonical columns and reviewed phishing/legitimate labels.
Historical source files remain private. Requires pandas.
"""
import argparse, hashlib, re, json
from pathlib import Path
import pandas as pd
ROOT=Path(__file__).resolve().parents[2]
def norm(s):
    s=str(s).lower().replace("�"," ")
    s=re.sub(r"https?://\S+|www\.\S+|\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\S*", " URL_TOKEN ",s)
    s=re.sub(r"\S+@\S+"," EMAIL_TOKEN ",s)
    s=re.sub(r"\b\d{5,}\b"," PHONE_TOKEN ",s)
    return re.sub(r"\s+"," ",s).strip().casefold()
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--review",type=Path,nargs="+",required=True)
    p.add_argument("--history",type=Path,nargs="+",required=True)
    p.add_argument("--kind",choices=["text","paired"],required=True)
    a=p.parse_args()
    historical=set()
    for path in a.history:
        d=pd.read_csv(path,keep_default_na=False)
        col=next(c for c in d.columns if c.strip().lower() in ("text","email text","message_text"))
        historical.update(d[col].map(norm))
    df=pd.concat([pd.read_csv(x,keep_default_na=False) for x in a.review],ignore_index=True)
    cols=["id","text","url","label","source","language","group_id","is_synthetic"]
    df=df[cols].copy()
    initial=len(df)
    df=df[df.label.isin(["phishing","legitimate"]) & df.text.str.strip().ne("") & df.language.str.lower().eq("en") & df.is_synthetic.astype(str).str.lower().isin(["false","0"])].copy()
    df=df[df.url.str.strip().eq("") if a.kind=="text" else df.url.str.strip().ne("")].copy()
    df["_key"]=df.text.map(norm)
    overlap=int(df._key.isin(historical).sum())
    df=df[~df._key.isin(historical)].copy()
    conflicts=df.groupby("_key").label.nunique()
    df=df[~df._key.isin(conflicts[conflicts>1].index)].copy()
    # Group exact normalized templates and supplied campaign/message groups transitively.
    parent={}
    def root(x):
        parent.setdefault(x,x)
        while parent[x]!=x:
            parent[x]=parent[parent[x]]
            x=parent[x]
        return x
    def union(x,y):
        x,y=root(x),root(y)
        if x!=y: parent[max(x,y)]=min(x,y)
    for r in df.itertuples(index=False,name=None):
        row=dict(zip(df.columns,r))
        if not str(row["group_id"]).strip(): raise ValueError("Missing group_id")
        union("t:"+row["_key"],"g:"+str(row["source"])+":"+str(row["group_id"]))
    df["group_id"]=df._key.map(lambda k:hashlib.sha256(root("t:"+k).encode()).hexdigest())
    df=df.drop_duplicates(["_key","url"]).drop(columns="_key")
    if not df.id.is_unique: raise ValueError("Duplicate IDs")
    val=df.group_id.map(lambda g:int(g[:16],16)%5==0)
    out=ROOT/"datasets/splits"/a.kind
    report={"input_rows":initial,"historical_overlap_removed":overlap,"history":{str(x):sha(x) for x in a.history},"review":{str(x):sha(x) for x in a.review},"files":{},"limitations":"Exact normalized overlap only; near duplicates, source licenses, privacy, URL training overlap and cross-task overlap require separate audit."}
    parts=[("validation",df[val]),("test",df[~val])]
    print(json.dumps({"kind":a.kind,"input_rows":initial,"historical_overlap_removed":overlap,"remaining_classes":df.label.value_counts().to_dict(),"split_classes":{name:d.label.value_counts().to_dict() for name,d in parts}},indent=2),flush=True)
    for name,d in parts:
        if set(d.label)!={"phishing","legitimate"}: raise ValueError(name+" lacks both classes; obtain more reviewed data")
    out.mkdir(parents=True,exist_ok=True)
    for name,d in parts:
        path=out/f"{a.kind}_{name}.csv"
        d[cols].to_csv(path,index=False)
        report["files"][name]={"rows":len(d),"classes":d.label.value_counts().to_dict(),"sha256":sha(path)}
    (out/"audit.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report,indent=2))
if __name__=="__main__":main()
