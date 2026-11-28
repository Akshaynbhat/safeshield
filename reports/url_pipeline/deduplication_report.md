# Deduplication (Phase 4)

Key: the address normalised as the app's link model does it (`backend/text/url_model.normalize`): lower case, no scheme, no `www.`, no port or user, no closing slash, query kept. Different URLs on one domain are kept: they are different pages.

- Source rows: 3,264,982. Distinct URLs: 1,286,376. Rows merged as repeats within or across sources: 1,978,606. Conflicting labels: 94,589 (excluded).

## URLs listed by more than one source

| Sources | Shared URLs |
|---|---|
| ealvaradob_urls + kaggle_malicious_phish + malicious_600k + phishing_legit_urls | 346874 |
| ealvaradob_urls + phishing_legit_urls | 339448 |
| kaggle_malicious_phish + malicious_600k | 188306 |
| phishtank + phiusiil | 2141 |
| ealvaradob_urls + phishing_legit_urls + phiusiil | 1410 |
| ealvaradob_urls + kaggle_malicious_phish + malicious_600k + phishing_legit_urls + phiusiil | 1202 |
| ealvaradob_urls + kaggle_malicious_phish + malicious_600k | 777 |
| ealvaradob_urls + phiusiil | 94 |
| ealvaradob_urls + phishing_legit_urls + phishtank + phiusiil | 25 |
| kaggle_malicious_phish + malicious_600k + phiusiil | 16 |
| ealvaradob_urls + kaggle_malicious_phish + phishing_legit_urls | 16 |
| ealvaradob_urls + kaggle_malicious_phish + malicious_600k + phishing_legit_urls + phishtank + phiusiil | 15 |
| ealvaradob_urls + phishing_legit_urls + phishtank | 10 |
| ealvaradob_urls + kaggle_malicious_phish + malicious_600k + phishing_legit_urls + phishtank | 9 |
| kaggle_malicious_phish + malicious_600k + phishtank + phiusiil | 6 |
| openphish + phishtank | 5 |
| ealvaradob_urls + kaggle_malicious_phish | 4 |
| ealvaradob_urls + phishtank | 2 |
| kaggle_malicious_phish + malicious_600k + phishtank | 1 |
| ealvaradob_urls + phishtank + phiusiil | 1 |

## Near-duplicates

- 14,678 groups of URLs differ only in their query string (118,229 URLs); 50,395 groups share a parent path. They are kept, and as the split is by registered domain, none crosses splits.
- Per-source duplicate counts are in `dataset_audit.md`.
