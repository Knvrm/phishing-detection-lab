# Benchmark v1 — protocol for model and mechanism testing

## 1. Dataset roles

| File | Role | What it can measure |
|---|---|---|
| `url_control.csv` (to be generated from UCI PhiUSIIL) | Balanced URL control, 1,000 legitimate + 1,000 phishing | Accuracy, precision, recall, F1, specificity, FPR, balanced accuracy; only after training-overlap audit |
| `url_phishing_positive.csv` | IEEE phishing URL positives, deduplicated | Detection rate/recall on this positive-only source; not FPR or accuracy |
| `ieee_messages_clean.csv` | IEEE phishing SMS positives | Detection rate/recall on this positive-only source; not FPR or accuracy |
| `text_control.csv` (from Scam-Shield output) | Mixed legitimate/phishing text control | Text-model classification metrics; spam must remain outside the binary phishing/legitimate test |
| `text_spam_aux.csv` | Spam-only auxiliary set | Separate robustness check; do not relabel spam as phishing |
| `paired_control_phishing_positive.csv` | Campaign template + URL pairs from the same IEEE campaign record | End-to-end positive-case behavior; aggregate by campaign as well as by row because multiple URLs may belong to one campaign |
| `edge_cases.csv` | 20 manually authored cases | Functional checks of whitelist, lookalikes, no-URL path, and independent text/URL decisions; not a statistical benchmark |

## 2. Required experiment sequence

Run every test with frozen model files and record the exact model/configuration version.

1. URL model alone on `url_control.csv`.
2. URL model alone on `url_phishing_positive.csv` and `ieee_campaign_urls.csv` (positive-only recall/detection rate only).
3. Text model alone on `text_control.csv` using `message_text` / `text` as input. Keep `spam` in a separate auxiliary run.
4. Text model alone on `ieee_messages_clean.csv` using both `message_text` and `message_text_without_urls` as two distinct input variants.
5. URL heuristics alone; text heuristics alone.
6. Combined mode: URL + text + heuristics.
7. Cascade mode: URL first, text only in the configured uncertainty interval. Record how often level 2 was invoked.
8. Edge-case functional checks, one case at a time, checking expected URL and text decisions separately.

## 3. Metrics

For each binary labelled control set, report TP, TN, FP, FN, accuracy, precision, recall, F1, specificity, FPR, and balanced accuracy. If calibrated probabilities are available, also report ROC-AUC and PR-AUC and provide a threshold table. Do not compare models using accuracy alone.

For positive-only IEEE data, report only TP, FN, recall/detection rate, and optionally precision only if a valid negative set is also included in the same experiment. Explicitly label these as positive-only results.

For the cascade, additionally report:
- share of samples decided at URL level without text analysis;
- share sent to text level;
- final TP/TN/FP/FN and metrics;
- latency per URL-only case and per cascade case, measured locally in the browser.

## 4. Rules against misleading results

- Do not merge synthetic `edge_cases.csv` into statistical metrics.
- Do not treat IEEE positive-only records as legitimate/negative examples.
- Do not treat `spam` as phishing.
- Do not randomly split records from the same campaign across train and test. For paired/campaign data, group by `campaign_id` if making a split.
- Do not claim an independent test if exact or near-duplicate overlap with the model's training corpora has not been checked. The current URL preparation script can remove exact URL overlaps if the training URL corpus is supplied.
- Do not visit candidate URLs. Feature extraction and tests should operate on URL strings only, consistent with the local/offline design.
- Keep the URL and text models unchanged during baseline testing. Tune thresholds only after the baseline is recorded, and keep tuned results separate from baseline results.

## 5. Current known counts

- IEEE messages: 68,029 phishing-positive SMS.
- IEEE campaigns: 35,128 phishing-positive campaign records.
- URLs extracted from campaign records: 36,476 occurrences, 3,097 unique URL strings.
- URLs extracted from actual SMS bodies: 14,574 occurrences, 2,030 unique URL strings.
- Deduplicated IEEE URL positive pool: 3,103 URLs (campaign + SMS sources).
- Paired campaign template/URL rows: 36,476. These are associated within the same campaign record, not joined to the separate SMS file by row order or unrelated IDs.
- Edge cases: 20 synthetic/manual records.
- Scam-Shield test.csv, as processed locally by the user: 1,886 binary records (1,146 phishing/scam, 740 legitimate/safe) and 240 spam auxiliary records.

## 6. Next integration requirement

The benchmark data can be prepared independently of Django. To execute the actual browser models and mechanisms, we need the current inference implementation (repository link or the small relevant files: URL feature extraction + ONNX inference, text JSON inference, heuristics, and test-page runner). The full project archive is not necessary if those files are available.
