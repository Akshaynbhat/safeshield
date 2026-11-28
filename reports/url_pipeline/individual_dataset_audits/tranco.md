# Tranco top 1M domains

- Id: `tranco`
- Origin: https://tranco-list.eu/
- Kind: domain_list
- Composition: domain popularity ranking, not URLs, not a safety list
- Licence: free (Tranco terms)
- Collection time: unknown
- Files: `safeshield_url_dataset_downloader/datasets/raw/urls/benign/tranco/top-1m.csv.zip`, `safeshield_url_dataset_downloader/datasets/raw/urls/benign/tranco/extracted/top-1m.csv`
- Notes: Popular is not safe: the list includes ad, tracking and abused hosting domains. Used only to name popular domains in the hard-negative analysis.

## Measured

```json
{
  "records": 1000000,
  "malformed": 0,
  "first": [
    "1: google.com",
    "2: cloudflare.com",
    "3: amazonaws.com"
  ]
}
```

## Label mapping (declared, checked in label_validation_report.md)

- `listed` -> unknown
