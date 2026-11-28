# Phishing dataset, other parts (texts, webs, combined)

- Id: `ealvaradob_other`
- Origin: https://huggingface.co/datasets/ealvaradob/phishing-dataset
- Kind: non_url
- Composition: emails, SMS, HTML pages, and a mix including the URL part
- Licence: Apache-2.0
- Collection time: unknown
- Files: `safeshield_url_dataset_downloader/datasets/raw/urls/mixed/ealvaradob_phishing/texts.json`, `safeshield_url_dataset_downloader/datasets/raw/urls/mixed/ealvaradob_phishing/webs.json`, `safeshield_url_dataset_downloader/datasets/raw/urls/mixed/ealvaradob_phishing/combined_full.json`, `safeshield_url_dataset_downloader/datasets/raw/urls/mixed/ealvaradob_phishing/combined_reduced.json`
- Notes: Not URL data (or duplicates urls.json): audited, not used.

## Measured

```json
{
  "files": {
    "texts.json": {
      "records": 20137,
      "labels": {
        "0": 12465,
        "1": 7672
      },
      "url_like_records": 4,
      "status": "read completely"
    },
    "webs.json": {
      "records": 15756,
      "labels": {
        "1": 5492,
        "0": 10264
      },
      "url_like_records": 0,
      "status": "read completely"
    },
    "combined_full.json": {
      "records": 871590,
      "labels": {
        "0": 467662,
        "1": 403928
      },
      "url_like_records": 834603,
      "status": "read completely"
    },
    "combined_reduced.json": {
      "records": 77677,
      "labels": {
        "0": 44975,
        "1": 32702
      },
      "url_like_records": 41741,
      "status": "read completely"
    }
  }
}
```

