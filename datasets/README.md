# Dataset registry — migration stage 1

No legacy files are moved or deleted. Paths below refer to existing files. Provenance claims are provisional until source, license, checksum and training overlap are audited.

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
| benchmark_v1_working/datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv | raw URL candidate | UCI PhiUSIIL, source labels 1 legitimate / 0 phishing; verify license and overlap |
| benchmark_v1_working/datasets/processed/url_control.csv | URL control | inspect url_control_audit.txt and preparation script |
| benchmark_v1_working/url_phishing_positive.csv | positive URL | IEEE-derived, verify extraction |
| benchmark_v1_working/ieee_messages_clean.csv | positive text candidate | IEEE SMS phishing corpus; contains recipient identifiers; do not redistribute derivatives with identifiers; audit spam and language |
| benchmark_v1_working/ieee_message_urls.csv | message URL associations | IEEE-derived |
| benchmark_v1_working/ieee_campaign_urls.csv | campaign URL associations | IEEE-derived |
| benchmark_v1_working/ieee_campaigns_clean.csv | campaign templates | IEEE-derived; not real reconstructed messages |
| benchmark_v1_working/paired_control_phishing_positive.csv | positive paired candidate | IEEE-derived; audit template vs actual messages |
| benchmark_v1_working/edge_cases.csv | synthetic stress cases | separate URL/text labels |
| detector/static/text_smoke_20.csv | synthetic smoke | 10 positive / 10 negative, not benchmark |
| detector/static/test.csv | legacy test | malformed CSV; provenance unverified |
| detector/static/example.csv | legacy example | provenance unverified |
| detector/static/paired_phishing_testset_200.csv | legacy paired | provenance unverified |
| detector/static/url_sample_1000.csv | legacy URL | provenance unverified |
| detector/static/url_model_test_results.csv | legacy predictions | not input dataset |
| detector/static/с правилами.csv | legacy artifact | role/provenance unverified |
| ml/data/url_dataset.csv | possible training data | confirm training lineage before testing |
| ml/data/phishing_client_final_35features.parquet | ML features | confirm training lineage |
| ml/data/phishing_own_features.parquet | ML features | confirm training lineage |
| static/test_samples.json | legacy samples | provenance unverified |
| prepare_scam_shield.py | preparation tool | processed text dataset not confirmed in repository |

ZIP archives are legacy snapshots, not independent datasets.

## Acceptance gates
Record original URL, citation, license, retrieval date, SHA-256, source label mapping, language, counts, deduplication and group split method, training overlap audit, preparation command and output hash. Keep validation separate from final test. Do not visit dataset URLs. Keep positive-only sets separate from binary controls. Do not claim spam is phishing. Avoid publishing personal identifiers.

Candidate sources: https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset and https://github.com/wspr-ncsu/sms-phishing . Scam-Shield source and training provenance still need verification.
