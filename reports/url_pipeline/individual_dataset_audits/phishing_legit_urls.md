# Phishing and legitimate URLs (Kaggle, harisudhan411)

- Id: `phishing_legit_urls`
- Origin: https://www.kaggle.com/datasets/harisudhan411/phishing-and-legitimate-urls
- Kind: url
- Composition: compilation (JPCERT, Kaggle sets, GitHub lists)
- Licence: not stated in the files
- Collection time: unknown
- Files: `safeshield_url_dataset_downloader/archive (3).zip`
- Notes: Arrived as 'archive (3).zip' with column 'status'. Its meaning is decided from the data (labels.py).

## Measured

```json
{
  "records": 822010,
  "missing_url": 0,
  "missing_label": 0,
  "malformed_host": 557,
  "with_scheme_share": 0.2604,
  "contains_angle_brackets": 183,
  "exact_duplicates": 13971,
  "normalized_duplicates": 38462,
  "unique_normalized": 783548,
  "original_labels": {
    "1": 427028,
    "0": 394982
  },
  "length_median": 32,
  "length_p99": 191,
  "seconds": 10.7
}
```

## Sample records (defanged)

- label `0`: `0000111servicehelpdesk[.]godaddysites[.]com`; `000011accesswebform[.]godaddysites[.]com`; `00003[.]online`; `0009servicedeskowa[.]godaddysites[.]com`
- label `1`: `hxxp://www[.]crestonwood[.]com/router[.]php`; `hxxp://rgipt[.]ac[.]in`; `hxxp://www[.]iracing[.]com/tracks/gateway-motorsports-park/`; `hxxp://www[.]mutuo[.]it`

