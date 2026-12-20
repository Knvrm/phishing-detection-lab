import json
from pathlib import Path

import joblib
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent

model_path = BASE_DIR / "ml" / "models" / "phishing_own_gb_model.pkl"
data_path = BASE_DIR / "ml" / "data" / "phishing_own_features.parquet"

model = joblib.load(model_path)
df = pd.read_parquet(data_path)

X = df.drop(columns=["url", "is_phishing"])
y = df["is_phishing"]

samples = []

for sample_index in range(100):
    sample = X.iloc[sample_index].astype("float32")
    proba = model.predict_proba([sample.values])[0].tolist()
    prediction = int(model.predict([sample.values])[0])

    samples.append({
        "sample_index": sample_index,
        "url": str(df.iloc[sample_index]["url"]).strip().replace("&amp;", "&"),
        "true_label": int(y.iloc[sample_index]),
        "features": sample.values.tolist(),
        "feature_names": X.columns.tolist(),
        "python_proba": {
            "legitimate": proba[0],
            "phishing": proba[1],
        },
        "python_prediction": prediction,
    })

out_path = BASE_DIR / "static" / "test_samples.json"

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(samples, f, ensure_ascii=False, indent=2)

print("Saved:", out_path)
print("Samples:", len(samples))