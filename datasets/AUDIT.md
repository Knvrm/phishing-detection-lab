# Dataset audit — preliminary, repository evidence

## URL
Existing report states 235795 raw rows, 425 exact duplicates and 2000 balanced sampled rows. Its overlap check is conditional on training_urls.csv, absent from the inspected tree. Zero removed is not evidence of independence. Actual training lineage remains unverified. New offline audit checks all three available ML data files, reports hashes, rejects conflicting normalized labels, and exports a candidate pool only. Host grouping is preliminary; registrable-domain and campaign grouping are still required.

Run from repository root:
```
python datasets/tools/audit_url_pool.py
python datasets/tools/audit_url_pool.py --write
```
Requires pandas and pyarrow. Not executed against full files by assistant.

## Text
prepare_scam_shield.py expects datasets/raw/scam_shield/test.csv, not present in inspected tree. Its output retains original label and adds label_normalized, incompatible with lab's label selection. It maps all scam to phishing, which needs taxonomy review. Spam is separate. Source URL, license and model training text corpus not confirmed.
IEEE message file includes recipient identifiers and multilingual promotional content; positive labels require review. Do not copy recipient identifiers into new outputs. Existing IEEE data in public repository needs owner privacy review, including Git history. Do not publish raw derivatives.
Synthetic text_smoke_20.csv is accepted for functional checks only.

## Paired
paired_control_phishing_positive.csv uses campaign templates with placeholders and URL associations, not reconstructed actual messages. Keep distinct from message-level pairs. No verified negative paired control yet.
edge_cases.csv has separate expected URL and text labels; do not collapse without defining message-level ground truth.

## Legacy
test.csv has whole-row quoting; example.csv, paired_phishing_testset_200.csv, url_sample_1000.csv and с правилами.csv need provenance. url_model_test_results.csv is predictions. static/test_samples.json is model parity fixture: prepare_test_sample.py uses first 100 rows of phishing_own_features.parquet, not an independent benchmark.
ZIPs are snapshots. No legacy files removed or moved.

## Next gates
Run URL audit locally; verify model training manifests, source licenses and text taxonomy; build group-disjoint validation/test splits; record counts and hashes; prepare text and paired controls. Only then migrate or archive legacy files. No scientific test claims yet.
