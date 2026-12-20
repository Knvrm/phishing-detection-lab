# SmishX audit
Source: https://github.com/yizhu-joy/SmishX/blob/116a8c827741e0572563f678d25ed04306b1e3ff/data/dataset.csv
Owner-reported local execution, not independently reproduced.
Source SHA256: 8d65e373b17477c34e8f1c619e6f59d249e8fca21276cabdd03a55d11a469285
Source: 622 legitimate, 319 spam, 259 smishing. Map smishing to phishing; exclude spam.
TEXT: 546 candidates, 517 historical normalized overlaps, 26 remaining (24 legitimate, 2 phishing). Validation 5 legitimate and 2 phishing; test 19 legitimate only. Rejected; no valid binary TEXT split.
PAIRED: 230 candidates, 20 historical normalized overlaps, 175 remaining (51 legitimate, 124 phishing).
Validation: 30 (12 legitimate, 18 phishing), SHA256 74b9623e297bd8c9028ff62ebde58f56a83f9047b7c8769136fa3ff0b6342e95
Test: 145 (39 legitimate, 106 phishing), SHA256 a64057fc433029742dd95535acb060ed81e83251f50981a619b2cd59922ed89c
Historical SHA256:
- text_dataset_combined_final.csv: 9420a65142d4fcc2cb76d67920ad96b5bbae8313992791b3578557f8f3f0f60a
- smishing_dataset.csv: ec066ab2f0c7c99eb680ca942a1f2dd878111d21ca69707ff9bac9d1c9c31c04
- Phishing_Email.csv: 18ef4fff1acb8986f0ab01e83ede6025420c829656af5a377560fce17e153b97
Candidate SHA256: 4086b877ba03bf59e2fa9e759663e3486cbef8cb9869fc41cf1e3ef9590c4942
PAIRED is provisional only. URL training overlap, near duplicates, language, licensing, privacy, campaign grouping and source provenance remain unverified. Keep message files local. Do not tune on test. TEXT requires another independent source for both classes; IEEE alone cannot solve the negative-class shortage.
