# benchmark_v1_working — interim experimental package

This package contains the cleaned IEEE SMS Phishing data already supplied by the user, a positive-only phishing URL pool, paired campaign-template/URL examples, and synthetic edge cases. It is not yet a complete balanced benchmark because the legitimate URL control file must still be generated and the Scam-Shield processed CSVs remain on the user's computer.

## Main data files
- `ieee_messages_clean.csv` — 68,029 phishing-positive SMS records.
- `ieee_campaigns_clean.csv` — 35,128 phishing-positive campaign records.
- `ieee_message_urls.csv` — 14,574 URL occurrences extracted from actual SMS bodies (2,030 unique strings).
- `ieee_campaign_urls.csv` — 36,476 URL occurrences from campaign URL lists (3,097 unique strings).
- `url_phishing_positive.csv` — 3,103 deduplicated phishing URL strings from IEEE sources.
- `paired_control_phishing_positive.csv` — 36,476 campaign-template/URL associations; repeated campaign templates are expected.
- `edge_cases.csv` — 20 synthetic/manual functional checks, not for statistical metrics.

## Scam-Shield result already processed locally
The user's local script reported 1,886 binary text records (1,146 phishing/scam and 740 legitimate/safe) and 240 spam records for a separate auxiliary set. Do not relabel spam as phishing.

## Missing balanced URL control
`prepare_url_control.py` downloads UCI PhiUSIIL dataset #967 and samples 1,000 legitimate + 1,000 phishing URL strings. UCI documents 134,850 legitimate and 100,945 phishing URLs, with label 1 = legitimate and 0 = phishing, and CC BY 4.0 licensing. The dataset includes both URL and webpage-derived fields; this project uses only the URL string, not its precomputed features. Exact overlap with training data should be removed when the user's training URL corpus is available. If no training corpus is supplied, independence cannot be guaranteed.

Run from the folder containing the script:
```bash
pip install pandas ucimlrepo
python tools/prepare_url_control.py
```

## Testing
See `TEST_PROTOCOL_v1.md` for the experiment sequence, metrics, and restrictions. `evaluate_predictions.py` computes binary metrics from a CSV with `true_label` and `predicted_label` columns (optional `probability_phishing`).
