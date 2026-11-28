# URLhaus recent URLs

- Id: `urlhaus`
- Origin: https://urlhaus.abuse.ch/downloads/csv_recent/
- Kind: url
- Composition: threat feed: malware distribution URLs, reported
- Licence: CC0 (abuse.ch terms in file header)
- Collection time: dateadded per row
- Files: `safeshield_url_dataset_downloader/datasets/raw/urls/urlhaus/recent.csv`
- Notes: Present on disk although the downloader's registry lists URLhaus as failed (410 from another endpoint). Offline URLs stay malicious.

## Measured

```json
{
  "records": 36664,
  "missing_url": 0,
  "missing_label": 0,
  "malformed_host": 0,
  "with_scheme_share": 1.0,
  "contains_angle_brackets": 0,
  "exact_duplicates": 0,
  "normalized_duplicates": 2418,
  "unique_normalized": 34246,
  "original_labels": {
    "malware_download": 36662,
    "c2": 2
  },
  "length_median": 80,
  "length_p99": 175,
  "seconds": 0.3
}
```

## Sample records (defanged)

- label `malware_download`: `hxxps://raw[.]githubusercontent[.]com/abc509791-svg/Zelda-on-PC/refs/heads/develop/src/create-next-skeleton-v2[.]1[.]zip`; `hxxp://27[.]19[.]59[.]78:50165/i`; `hxxp://115[.]55[.]229[.]123:40917/bin[.]sh`; `hxxps://download-featherwallet[.]org/downloads/feather-2[.]8[.]1-win[.]zip`
- label `c2`: `hxxp://103[.]216[.]153[.]140:10086/`; `hxxp://209[.]99[.]190[.]93:443/task`

## Label mapping (declared, checked in label_validation_report.md)

- `malware_download` -> malware
