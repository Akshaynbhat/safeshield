# Label mapping (Phase 5)

Categories: benign, phishing, malware, defacement, other_malicious, unknown/uncertain. The binary target is malicious (phishing, malware, defacement, other_malicious) against benign; unknown and uncertain rows are never forced into either. Original labels are kept in every normalised row (`original_label`).

| Source | Original label | Category |
|---|---|---|
| kaggle_malicious_phish | benign | benign |
| kaggle_malicious_phish | phishing | phishing |
| kaggle_malicious_phish | malware | malware |
| kaggle_malicious_phish | defacement | defacement |
| phishing_legit_urls | 0 | phishing |
| phishing_legit_urls | 1 | benign |
| malicious_600k | 0 | benign |
| malicious_600k | 1 | defacement |
| malicious_600k | 2 | malware |
| malicious_600k | 3 | phishing |
| phiusiil | 0 | phishing |
| phiusiil | 1 | benign |
| ealvaradob_urls | 1 | phishing |
| ealvaradob_urls | 0 | benign |
| phishtank | verified=yes | phishing |
| openphish | listed | phishing |
| urlhaus | malware_download | malware |
| urlhaus | c2 | other_malicious |
| phishing_link_pattern | legitimate | benign |
| phishing_link_pattern | phishing | phishing |

- `urlhaus` `c2` (2 rows) is other_malicious. Offline URLhaus entries stay malicious: being offline now says nothing about what they were.
- `tranco` is not labelled: popularity is not safety. It names popular domains in the hard-negative analysis only.
- Datasets without URL strings (ISCX feature files, UCI URL Reputation) and the non-URL ealvaradob files have no mapping: they are not used.
- `spam` exists only in the ISCX feature files, which can't be used; no spam label is mapped to phishing anywhere.
- A URL listed by several sources with opposite labels is `uncertain` and excluded (label_validation_report.md).
