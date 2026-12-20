# NUS / IMC candidate audit
Owner-reported local run of prepare_nus_imc.py, commit 9caf374. Not independently reproduced.
NUS: 55835 input, 3655 historical overlaps, 2153 URL/marker, 404 empty/non-Latin, 6598 duplicates, 43025 candidates.
IMC: 33869 total, 22078 English, 9799 URL/marker, 3587 duplicates, 1 empty/non-Latin, 0 detected historical overlaps, 8691 candidates.
English IMC categories before filtering: banking 10495, others 4586, government 1922, delivery 1676, telecom 1630, spam 1387, wrong number 304, hey mum/dad 77, empty 1.
SHA256:
- nus_sms.zip: bf73d77fce35c703dab21826cd2c1698205358c2c25b2d43da1f08671b825bdc
- IMC dataset.csv: 1bbd1e9e82c3ea023112207b80da268a5c4a07d2353c2b0898360ab037fa9a64
- nus_imc_candidates.csv: d7ff631033fb71060b4ad7d28e28c2542dabf68d123dc620c77207892fa308c5
Candidates are not final labels. Prioritize banking, government, delivery and telecom for review, not automatic ground truth. NUS legitimacy and language require review. IMC redaction may remove URLs; distinguish text-only input from originally URL-free messages. Source/class confounding, near duplicates, campaign grouping, privacy, licensing and cross-task overlap remain. No final TEXT split yet. Keep raw and candidate files local.
