# OpenPhish community feed

- Id: `openphish`
- Origin: https://openphish.com/feed.txt
- Kind: url
- Composition: threat feed: automatic detection, current only
- Licence: community feed terms
- Collection time: about 28 November 2026 (download time)
- Files: `safeshield_url_dataset_downloader/datasets/raw/urls/threat_feeds/openphish/feed.txt`
- Notes: No per-row dates.

## Measured

```json
{
  "records": 300,
  "missing_url": 0,
  "missing_label": 0,
  "malformed_host": 0,
  "with_scheme_share": 1.0,
  "contains_angle_brackets": 0,
  "exact_duplicates": 0,
  "normalized_duplicates": 5,
  "unique_normalized": 295,
  "original_labels": {
    "listed": 300
  },
  "length_median": 46,
  "length_p99": 92,
  "seconds": 0.0
}
```

## Sample records (defanged)

- label `listed`: `hxxp://qavzuni-mpt-felmero-r4k7xa852[.]pages[.]dev/`; `hxxps://robinhoodlogixrobin[.]gitbook[.]io/`; `hxxps://site-4hlbnzwqd[.]godaddysites[.]com/`; `hxxp://web[.]btzyw[.]com/`

## Label mapping (declared, checked in label_validation_report.md)

- `listed` -> phishing
