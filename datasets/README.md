# Dataset registry — migration stage 1

Legacy datasets have been relocated; obsolete project archives removed from current tree, retained in Git history. Paths below refer to existing files. Provenance claims are provisional until source, license, checksum and training overlap are audited.

## Target layout
- datasets/raw/ — immutable source snapshots (restricted data outside public Git)
- datasets/processed/url/, text/, paired/ — normalized records
- datasets/splits/ — validation and held-out test manifests
- datasets/smoke/ — synthetic functional checks
- datasets/tools/ — reproducible preparation scripts
- results/ — predictions and experiment manifests, not input datasets

Canonical CSV: id,text,url,label,source,language,group_id,is_synthetic. UTF-8, comma delimiter, standard CSV quoting. label: phishing or legitimate; 1=phishing, 0=legitimate only after explicit source mapping. Spam is not automatically phishing. Empty text or URL allowed, not both. Preserve separate component labels for edge cases.

## Existing assets
| Path | Role | Provenance / status |
|---|---|---|
| datasets/legacy/benchmark_v1/datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv | raw URL candidate | UCI PhiUSIIL, source labels 1 legitimate / 0 phishing; verify license and overlap |
| datasets/legacy/benchmark_v1/datasets/processed/url_control.csv | URL control | inspect url_control_audit.txt and preparation script |
| datasets/legacy/benchmark_v1/url_phishing_positive.csv | positive URL | IEEE-derived, verify extraction |
| datasets/legacy/benchmark_v1/ieee_messages_clean.csv | positive text candidate | IEEE SMS phishing corpus; contains recipient identifiers; do not redistribute derivatives with identifiers; audit spam and language |
| datasets/legacy/benchmark_v1/ieee_message_urls.csv | message URL associations | IEEE-derived |
| datasets/legacy/benchmark_v1/ieee_campaign_urls.csv | campaign URL associations | IEEE-derived |
| datasets/legacy/benchmark_v1/ieee_campaigns_clean.csv | campaign templates | IEEE-derived; not real reconstructed messages |
| datasets/legacy/benchmark_v1/paired_control_phishing_positive.csv | positive paired candidate | IEEE-derived; audit template vs actual messages |
| datasets/legacy/benchmark_v1/edge_cases.csv | synthetic stress cases | separate URL/text labels |
| datasets/smoke/text_smoke_20.csv | synthetic smoke | 10 positive / 10 negative, not benchmark |
| datasets/legacy/lab/test.csv | legacy test | malformed CSV; provenance unverified |
| datasets/legacy/lab/example.csv | legacy example | provenance unverified |
| datasets/legacy/lab/paired_phishing_testset_200.csv | legacy paired | provenance unverified |
| datasets/legacy/lab/url_sample_1000.csv | legacy URL | provenance unverified |
| results/legacy/url_model_test_results.csv | legacy predictions | not input dataset |
| datasets/legacy/lab/с правилами.csv | legacy artifact | role/provenance unverified |
| ml/data/url_dataset.csv | possible training data | confirm training lineage before testing |
| ml/data/phishing_client_final_35features.parquet | ML features | confirm training lineage |
| ml/data/phishing_own_features.parquet | ML features | confirm training lineage |
| static/test_samples.json | legacy samples | provenance unverified |
| prepare_scam_shield.py | preparation tool | processed text dataset not confirmed in repository |

ZIP archives are legacy snapshots, not independent datasets.

## Acceptance gates
Record original URL, citation, license, retrieval date, SHA-256, source label mapping, language, counts, deduplication and group split method, training overlap audit, preparation command and output hash. Keep validation separate from final test. Do not visit dataset URLs. Keep positive-only sets separate from binary controls. Do not claim spam is phishing. Avoid publishing personal identifiers.

Candidate sources: https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset and https://github.com/wspr-ncsu/sms-phishing . Scam-Shield source and training provenance still need verification.

## v1.0.2 frozen development registry
Local generated files are intentionally ignored by Git. Owner-reported counts and hashes are documented in linked reports; not independently reproduced.
| Asset | Local path | Counts | Report |
|---|---|---|---|
| URL | splits/url/ | validation 23751; test 209056; nested balanced 2k/10k/50k | [URL split](URL_SPLIT_REPORT.md) |
| TEXT | splits/text/text_validation.csv; text_test.csv | 500 / 2000 balanced | [TEXT](TEXT_FINAL_REPORT.md) |
| PAIRED | splits/paired/paired_validation.csv; paired_test.csv | 30 / 145 | [SmishX](SMISHX_REPORT.md) |
| Functional | smoke/ | 100 TEXT and 100 PAIRED generated | [Functional](FUNCTIONAL_REPORT.md) |
| Edge | smoke/edge_cases_v1.csv | 20 synthetic component scenarios | separate expected labels; no live reputation claim |
Paths relative to datasets/. Edge fixtures are not ordinary binary batch inputs; evaluate component expectations separately. Reserved domains simulate risk, not real malicious hosts. Never navigate dataset URLs.
Release scope: development readiness only, not final scientific validation. TEXT source-derived labels, source/class confounding, redaction, training near duplicates, privacy and licenses remain; PAIRED URL training overlap and campaign grouping remain; URL training lineage and domain overlap remain. Legacy IEEE files may contain identifiers and remain a privacy concern including Git history. Do not redistribute. No model changes. Keep test frozen and tune only on validation.
