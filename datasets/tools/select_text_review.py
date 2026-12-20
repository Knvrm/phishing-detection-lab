"""Create a local review queue; never automatically certify labels."""
import csv, hashlib, json
from collections import Counter, defaultdict
from build_text_controls import ROOT, norm, sha

def rank(s):
    return hashlib.sha256(("text-review-v1:"+s).encode()).hexdigest()

def main():
    base=ROOT/"datasets/local_review"
    src=base/"nus_imc_candidates.csv"
    imc=ROOT/"datasets/raw/imc2025/dataset.csv"
    with imc.open(encoding="utf-8-sig",newline="") as f:
        categories={f"IMC2025-{i}":r["scam_type"].strip().lower() for i,r in enumerate(csv.DictReader(f))}
    with src.open(encoding="utf-8-sig",newline="") as f:
        rows=list(csv.DictReader(f))
    # Reject normalized cross-source conflicts before sampling.
    labels=defaultdict(set)
    for r in rows: labels[norm(r["text"])].add(r["proposed_label"])
    rows=[r for r in rows if len(labels[norm(r["text"])])==1]
    buckets=defaultdict(list)
    allowed={"banking","government","delivery","telecom"}
    for r in rows:
        cat=categories.get(r["id"],"personal")
        if r["source"]=="IMC2025" and cat not in allowed: continue
        if r["source"] not in ("NUS","IMC2025"): continue
        r["category"]=cat
        buckets[cat].append(r)
    selected=[]
    counts=Counter()
    groups=Counter()
    # Cap messages per known author/template group; do not treat unknown groups as known authors.
    for cat,limit in [("personal",1800),("banking",900),("government",300),("delivery",300),("telecom",300)]:
        for r in sorted(buckets[cat],key=lambda r:rank(r["id"])):
            if counts[cat]>=limit: break
            key=(r["source"],r["group_id"])
            if groups[key]>=20: continue
            groups[key]+=1
            counts[cat]+=1
            r["label"]="needs_review"
            selected.append(r)
    path=base/"text_review_queue.csv"
    if path.exists(): raise FileExistsError("Review queue already exists; preserve your annotations.")
    cols=["id","text","url","label","source","language","group_id","is_synthetic","proposed_label","category"]
    with path.open("w",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=cols)
        w.writeheader()
        w.writerows(sorted(selected,key=lambda r:rank(r["id"])))
    report={"available_by_category":{k:len(v) for k,v in buckets.items()},"selected":dict(counts),"total":len(selected),"sha256":sha(path),"limitations":"Review queue only; no final labels or split. Exact normalized conflicts removed; near duplicates and cross-task overlap still require audit. IMC messages may be redacted. Keep local."}
    (base/"text_review_queue_audit.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report,indent=2))
if __name__=="__main__": main()
