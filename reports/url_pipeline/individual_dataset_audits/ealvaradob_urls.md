# Phishing dataset, URL part (Hugging Face, ealvaradob)

- Id: `ealvaradob_urls`
- Origin: https://huggingface.co/datasets/ealvaradob/phishing-dataset
- Kind: url
- Composition: compilation; its README says the URLs come from the harisudhan411 Kaggle set
- Licence: Apache-2.0 (README)
- Collection time: unknown
- Files: `safeshield_url_dataset_downloader/datasets/raw/urls/mixed/ealvaradob_phishing/urls.json`
- Notes: Class-balanced by its author, so its class mix is not natural.

## Measured

```json
{
  "records": 835697,
  "missing_url": 0,
  "missing_label": 0,
  "malformed_host": 557,
  "with_scheme_share": 0.2725,
  "contains_angle_brackets": 182,
  "exact_duplicates": 14298,
  "normalized_duplicates": 40441,
  "unique_normalized": 795256,
  "original_labels": {
    "0": 444933,
    "1": 390764
  },
  "length_median": 37,
  "length_p99": 222,
  "seconds": 5.6
}
```

## Sample records (defanged)

- label `1`: `hxxp://webmail-brinkster[.]com/ex/?email=%20%0%`; `www[.]sanelyurdu[.]com/language/homebank[.]tsbbank[.]co[.]nz/SignOn[.]htm`; `ee-billing[.]limited323[.]com`; `hxxp://paypal-support-help-inc[.]blogspot[.]com/`
- label `0`: `billsportsmaps[.]com/?p=1206`; `indiadaily[.]com/bolly_archive[.]htm`; `homepage[.]esoterica[.]pt/~jrfsousa/fortran[.]html`; `nj[.]com/hssports/blog/boysicehockey/index[.]ssf/2011/04/all-group_all-prep_and_all-area_boys_ice_hockey_selections_for_2010-11[.]html`

## Label mapping (declared, checked in label_validation_report.md)

- `1` -> phishing
- `0` -> benign
