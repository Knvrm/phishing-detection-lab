"""Build provisional source-labelled TEXT benchmark locally, not human-verified ground truth."""
import hashlib, json
from collections import Counter
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.neighbors import NearestNeighbors
from build_text_controls import ROOT, norm, sha

def main():
    src=ROOT/"datasets/local_review/text_review_queue.csv"
    paired=ROOT/"datasets/splits/paired"
    files=[paired/"paired_validation.csv",paired/"paired_test.csv"]
    d=pd.read_csv(src,keep_default_na=False)
    assert d.id.is_unique
    d=d[d.proposed_label.isin(["legitimate","phishing"])].copy()
    d["key"]=d.text.map(norm)
    p=pd.concat([pd.read_csv(f,keep_default_na=False) for f in files],ignore_index=True)
    overlap=set(p.text.map(norm))
    before=len(d)
    d=d[~d.key.isin(overlap)&d.key.ne("")].copy()
    exact_removed=before-len(d)
    d=d.reset_index(drop=True)
    keys=list(d.key)+list(p.text.map(norm))
    X=TfidfVectorizer(analyzer="char",ngram_range=(3,5),sublinear_tf=True).fit_transform(keys)
    nn=NearestNeighbors(metric="cosine",algorithm="brute",radius=.15,n_jobs=1).fit(X)
    neighbors=nn.radius_neighbors(X[:len(d)],return_distance=False)
    parent=list(range(len(d)))
    def root(i):
        while parent[i]!=i:
            parent[i]=parent[parent[i]]
            i=parent[i]
        return i
    def union(i,j):
        a,b=root(i),root(j)
        if a!=b: parent[max(a,b)]=min(a,b)
    groups={}
    blocked=set()
    for i,r in d.iterrows():
        k=(r.source,r.group_id)
        if k in groups: union(i,groups[k])
        else: groups[k]=i
        for j in neighbors[i]:
            if j>=len(d): blocked.add(i)
            else: union(i,int(j))
    d["cluster"]=[root(i) for i in range(len(d))]
    bad={root(i) for i in blocked}
    mixed=d.groupby("cluster").proposed_label.nunique()
    bad.update(mixed[mixed>1].index)
    d=d[~d.cluster.isin(bad)].copy()
    def rank(s): return hashlib.sha256(("text-final-v1:"+str(s)).encode()).hexdigest()
    d["group_id"]=d.cluster.map(lambda c:rank(d.loc[d.cluster==c,"id"].min()))
    d["rank"]=d.id.map(rank)
    d["label"]=d.proposed_label
    # Assign whole groups to validation until target reached; unused rows stay unused.
    parts={"validation":[],"test":[]}
    for label in ("legitimate","phishing"):
        q=d[d.label==label].sort_values("rank")
        valgroups=set()
        n=0
        for g,sub in q.groupby("group_id",sort=False):
            if n>=250: break
            valgroups.add(g); n+=len(sub)
        v=q[q.group_id.isin(valgroups)].head(250)
        t=q[~q.group_id.isin(valgroups)].head(1000)
        if len(v)!=250 or len(t)!=1000:
            raise ValueError(f"Insufficient {label}: validation={len(v)}, test={len(t)}; no files written")
        parts["validation"].append(v); parts["test"].append(t)
    out=ROOT/"datasets/splits/text"
    out.mkdir(parents=True,exist_ok=True)
    cols=["id","text","url","label","source","language","group_id","is_synthetic","category"]
    report={"status":"provisional_source_labels","input_sha256":sha(src),"paired_hashes":{f.name:sha(f) for f in files},"exact_paired_overlap_removed":exact_removed,"remaining":d.label.value_counts().to_dict(),"files":{},"limitations":"Source-derived labels, not manually verified. Source/class confounding, redaction artifacts, language, privacy, licensing and training near duplicates remain. Cosine similarity >=0.85 on character 3-5 grams is approximate. No claim of originally URL-free IMC messages."}
    for name,items in parts.items():
        q=pd.concat(items).sort_values("rank")
        path=out/f"text_{name}.csv"
        q[cols].to_csv(path,index=False)
        report["files"][name]={"rows":len(q),"classes":q.label.value_counts().to_dict(),"sha256":sha(path)}
    (out/"audit.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report,indent=2))
if __name__=="__main__": main()
