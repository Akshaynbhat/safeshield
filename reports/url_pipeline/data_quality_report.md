# Data quality (Phases 1 to 5)

## How sources wrote their URLs

A model learns whatever separates the labels, including how a source happened to write URLs. These shares are by source and label:

| Source | Label | n | https:// | http:// | No scheme | www. | Closing slash | Bare domain |
|---|---|---|---|---|---|---|---|---|
| kaggle_malicious_phish | malicious | 223070 | 6.2% | 62.3% | 31.6% | 47.9% | 13.7% | 11.0% |
| kaggle_malicious_phish | benign | 428103 | 0.5% | 7.8% | 91.7% | 3.1% | 26.0% | 11.1% |
| phishing_legit_urls | malicious | 394977 | 30.1% | 15.5% | 54.4% | 13.6% | 30.1% | 53.2% |
| phishing_legit_urls | benign | 427009 | 3.3% | 4.7% | 92.0% | 11.9% | 27.8% | 11.2% |
| malicious_600k | benign | 427982 | 0.5% | 7.8% | 91.7% | 3.1% | 26.0% | 11.1% |
| malicious_600k | malicious | 212993 | 6.4% | 60.5% | 33.1% | 48.6% | 12.4% | 11.5% |
| phiusiil | benign | 134850 | 100.0% | 0.0% | 0.0% | 100.0% | 0.0% | 100.0% |
| phiusiil | malicious | 100945 | 48.7% | 51.3% | 0.0% | 41.4% | 36.5% | 71.6% |
| ealvaradob_urls | malicious | 390759 | 29.2% | 15.8% | 55.0% | 13.5% | 29.9% | 52.6% |
| ealvaradob_urls | benign | 444914 | 6.6% | 5.1% | 88.3% | 13.6% | 28.3% | 11.4% |
| phishtank | malicious | 42416 | 95.5% | 4.5% | 0.0% | 4.1% | 23.1% | 24.2% |
| openphish | malicious | 300 | 43.7% | 56.3% | 0.0% | 9.0% | 82.7% | 81.7% |
| urlhaus | malicious | 36664 | 59.9% | 40.1% | 0.0% | 1.1% | 0.4% | 0.1% |

Kaggle and malicious-600k wrote 92% of benign URLs without a scheme and 3% with `www.`, against 32% and 48% for malicious ones; every PhiUSIIL benign URL is an `https://www.` home page. These say how the sets were built, not what the URLs are. So every model reads the normalised address (no scheme, no `www.`, no closing slash), and the scheme features are recorded for evidence but kept out of training. Bare domains remain more common among PhiUSIIL's benign rows; that bias can't be removed and is watched in per-source results.

## Findings

- Kaggle's labels are wrong on most of the URLs it shares with ealvaradob (label_validation_report.md); those URLs are excluded.
- Two pairs of sources are near-copies: malicious-600k of Kaggle, ealvaradob of harisudhan411. After merging, 1,286,376 distinct URLs remain of 3,264,982 rows.
- Class balance is engineered in several sources (ealvaradob says so), so no split's class mix is natural.
- Collection dates exist only for PhishTank and URLhaus. Nothing else is dated; no date is invented.
- Missing URLs: none. Unparseable addresses dropped: 85 across all sources (`build_results.json`).
