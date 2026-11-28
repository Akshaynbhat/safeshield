# PhiUSIIL Phishing URL dataset (UCI 967)

- Id: `phiusiil`
- Origin: https://archive.ics.uci.edu/dataset/967
- Kind: url
- Composition: real URLs with page features; legitimate from top sites, phishing from feeds
- Licence: CC BY 4.0 (UCI)
- Collection time: unknown
- Files: `safeshield_url_dataset_downloader/datasets/raw/urls/mixed/phiusiil/features.csv`, `safeshield_url_dataset_downloader/datasets/raw/urls/mixed/phiusiil/targets.csv`
- Notes: targets.csv is aligned to features.csv by row. Label meaning decided from the data (labels.py).

## Measured

```json
{
  "records": 235795,
  "missing_url": 0,
  "missing_label": 0,
  "malformed_host": 0,
  "with_scheme_share": 1.0,
  "contains_angle_brackets": 0,
  "exact_duplicates": 425,
  "normalized_duplicates": 4256,
  "unique_normalized": 231539,
  "original_labels": {
    "1": 134850,
    "0": 100945
  },
  "length_median": 28,
  "length_p99": 144,
  "seconds": 2.6
}
```

## Sample records (defanged)

- label `1`: `hxxps://www[.]southbankmosaics[.]com`; `hxxps://www[.]uni-mainz[.]de`; `hxxps://www[.]voicefmradio[.]co[.]uk`; `hxxps://www[.]sfnmjournal[.]com`
- label `0`: `hxxp://www[.]teramill[.]com`; `hxxp://www[.]f0519141[.]xsph[.]ru`; `hxxp://www[.]shprakserf[.]gq`; `hxxps://service-mitld[.]firebaseapp[.]com/`

