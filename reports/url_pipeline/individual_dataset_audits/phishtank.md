# PhishTank online-valid feed

- Id: `phishtank`
- Origin: https://data.phishtank.com/data/online-valid.csv
- Kind: url
- Composition: threat feed: community-reported, verified, online when downloaded
- Licence: free with attribution
- Collection time: submission_time per row
- Files: `safeshield_url_dataset_downloader/datasets/raw/urls/malicious/phishtank/online-valid.csv`
- Notes: Downloaded 28 November 2026.

## Measured

```json
{
  "records": 42416,
  "missing_url": 0,
  "missing_label": 0,
  "malformed_host": 2,
  "with_scheme_share": 1.0,
  "contains_angle_brackets": 0,
  "exact_duplicates": 2,
  "normalized_duplicates": 650,
  "unique_normalized": 41766,
  "original_labels": {
    "verified=yes": 42416
  },
  "length_median": 35,
  "length_p99": 311,
  "seconds": 0.3
}
```

## Sample records (defanged)

- label `verified=yes`: `hxxps://df5e3ed6[.]shubao5[.]net/d2ae39e5`; `hxxp://allegro[.]poland321[.]sbs`; `hxxp://allegrolokalnie[.]poland321[.]sbs`; `hxxps://allegro[.]pl-oferta90230982390[.]cfd/playstation-5-slim-digital-z-2-p/ciwuyhw`

## Label mapping (declared, checked in label_validation_report.md)

- `verified=yes` -> phishing
