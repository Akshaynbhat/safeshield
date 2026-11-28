# Phishing Link Pattern dataset (Hugging Face, darkknight25)

- Id: `phishing_link_pattern`
- Origin: https://huggingface.co/datasets/darkknight25/Phishing_Link_Pattern_Dataset
- Kind: url
- Composition: synthetic: written examples with descriptions, not observed URLs
- Licence: MIT (README)
- Collection time: unknown
- Files: `safeshield_url_dataset_downloader/datasets/raw/urls/malicious/phishing_link_pattern/advanced phishing link pattern dataset.jsonl`
- Notes: Used only as a labelled synthetic robustness set, never for training or as real-world evidence.

## Measured

```json
{
  "records": 1000,
  "missing_url": 0,
  "missing_label": 0,
  "malformed_host": 1,
  "with_scheme_share": 1.0,
  "contains_angle_brackets": 0,
  "exact_duplicates": 206,
  "normalized_duplicates": 208,
  "unique_normalized": 792,
  "original_labels": {
    "phishing": 500,
    "legitimate": 499,
    "ph phishing": 1
  },
  "length_median": 30,
  "length_p99": 44,
  "seconds": 0.0
}
```

## Sample records (defanged)

- label `phishing`: `hxxp://login-paypal-secure[.]com/update`; `hxxp://192[.]168[.]1[.]1-secure-bank[.]net/verify`; `hxxps://example[.]org/login?session=abc123`; `hxxp://amaz0n-secure-login[.]com/account/update`
- label `legitimate`: `hxxps://www[.]google[.]com`; `hxxps://trusted-bank[.]com`; `hxxps://facebook[.]com/login`; `hxxps://www[.]microsoft[.]com`
- label `ph phishing`: `hxxp://n3tflix-login[.]com/signin`

## Label mapping (declared, checked in label_validation_report.md)

- `legitimate` -> benign
- `phishing` -> phishing
