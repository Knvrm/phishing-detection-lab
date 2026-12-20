"""Compute binary classification metrics from a prediction CSV.

Required columns: true_label, predicted_label.
Optional: probability_phishing. Labels may be phishing/legitimate or 1/0.
Example:
  python evaluate_predictions.py predictions.csv
"""
from pathlib import Path
import sys
import pandas as pd
from sklearn.metrics import (confusion_matrix, accuracy_score, precision_score,
    recall_score, f1_score, roc_auc_score, average_precision_score)

if len(sys.argv) != 2:
    raise SystemExit('Usage: python evaluate_predictions.py predictions.csv')

path = Path(sys.argv[1])
df = pd.read_csv(path)
required = {'true_label', 'predicted_label'}
if not required.issubset(df.columns):
    raise SystemExit(f'Missing columns {required - set(df.columns)}')

mapping = {'phishing': 1, 'legitimate': 0, '1': 1, '0': 0, 1: 1, 0: 0,
           'true': 1, 'false': 0}
def encode(s):
    out = s.astype(str).str.strip().str.lower().map(mapping)
    if out.isna().any():
        vals = sorted(s[out.isna()].astype(str).unique())
        raise SystemExit(f'Unknown labels: {vals}')
    return out.astype(int)

y_true = encode(df['true_label'])
y_pred = encode(df['predicted_label'])
tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
metrics = {
    'n': len(df), 'TP': int(tp), 'TN': int(tn), 'FP': int(fp), 'FN': int(fn),
    'accuracy': accuracy_score(y_true, y_pred),
    'precision': precision_score(y_true, y_pred, zero_division=0),
    'recall': recall_score(y_true, y_pred, zero_division=0),
    'F1': f1_score(y_true, y_pred, zero_division=0),
    'specificity': tn / (tn + fp) if tn + fp else float('nan'),
    'FPR': fp / (fp + tn) if fp + tn else float('nan'),
    'balanced_accuracy': ((tp / (tp + fn) if tp + fn else 0) + (tn / (tn + fp) if tn + fp else 0)) / 2,
}
if 'probability_phishing' in df.columns:
    p = pd.to_numeric(df['probability_phishing'], errors='coerce')
    if p.notna().all() and y_true.nunique() == 2:
        metrics['ROC_AUC'] = roc_auc_score(y_true, p)
        metrics['PR_AUC'] = average_precision_score(y_true, p)
print(pd.Series(metrics).to_string())
out = path.with_name(path.stem + '_metrics.txt')
pd.Series(metrics).to_csv(out, header=False)
print(f'\nSaved: {out}')
