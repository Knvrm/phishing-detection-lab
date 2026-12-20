# URL dataset preparation — local run reported by project owner

Raw 235795; invalid 0; conflicting rows 2; duplicate rows 1137; overlap with available ML files 1849; candidate pool 232807 (133066 legitimate, 99741 phishing).
Candidate SHA-256: 776bd3b6c92ab997fb367e19719d9f5aca97a696bbfcaf19fd3e7c26abca5d4c
tldextract 5.4.0, offline PSL including private suffixes, deterministic group hash 10/90.

| Split | Rows | Legitimate | Phishing | SHA-256 |
|---|---:|---:|---:|---|
| validation full | 23751 | 13345 | 10406 | 5860fc789e9ec38437ff3dd76092c0c9f1b27bc30858d1e83cd82b608197bc81 |
| test full | 209056 | 119721 | 89335 | 952c0fc9e51d96e9f70d48e58a645d9acc2d5c762d6388538d10b0de9e3589fc |
| test 02000 | 2000 | 1000 | 1000 | 209d09c916aa418cffd52148061b1a7cbba860d73a9d65e36c39b9117d37978a |
| test 10000 | 10000 | 5000 | 5000 | b8b38eda08524356df8ded8bb40c2419e98f64489832e16e00cb93b6cefec829 |
| test 50000 | 50000 | 25000 | 25000 | 643990a43db4a0f8a99e3dc542eff3c868071f07a20d74ea639e64d8d88ebc96 |

Validation groups 19738; test groups 176318. Test subsets nested. Reported by owner, not independently recomputed. Training lineage, training-domain overlap and campaign overlap remain unverified. Keep test frozen; tune only on validation.
