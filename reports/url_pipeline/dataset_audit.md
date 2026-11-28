# Dataset audit (Phases 1 and 2)

Measured by `src/url_detection/data_processing/audit.py` on 28 November 2026. Every file's SHA-256 is in `dataset_integrity.json`; one row per dataset is in `dataset_manifest.csv`; each dataset has its own page under `individual_dataset_audits/`. URL samples in reports are defanged (`hxxp`, `[.]`).

## Records

| Dataset | Kind | Records | Unique (normalised) | Exact dups | Normalised dups | Malformed host | With scheme | Original labels |
|---|---|---|---|---|---|---|---|---|
| kaggle_malicious_phish | url | 651191 | 631693 | 10072 | 19498 | 78 | 28.9% | benign: 428103, defacement: 96457, phishing: 94111, malware: 32520 |
| phishing_legit_urls | url | 822010 | 783548 | 13971 | 38462 | 557 | 26.0% | 1: 427028, 0: 394982 |
| malicious_600k | url | 640993 | 631565 | 6 | 9428 | 77 | 27.8% | 0: 427982, 1: 95308, 3: 94058, 2: 23645 |
| phiusiil | url | 235795 | 231539 | 425 | 4256 | 0 | 100.0% | 1: 134850, 0: 100945 |
| ealvaradob_urls | url | 835697 | 795256 | 14298 | 40441 | 557 | 27.3% | 0: 444933, 1: 390764 |
| ealvaradob_other/texts.json | non_url | 20137 |  |  |  |  |  | 0: 12465, 1: 7672 |
| ealvaradob_other/webs.json | non_url | 15756 |  |  |  |  |  | 1: 5492, 0: 10264 |
| ealvaradob_other/combined_full.json | non_url | 871590 |  |  |  |  |  | 0: 467662, 1: 403928 |
| ealvaradob_other/combined_reduced.json | non_url | 77677 |  |  |  |  |  | 0: 44975, 1: 32702 |
| phishtank | url | 42416 | 41766 | 2 | 650 | 2 | 100.0% | verified=yes: 42416 |
| openphish | url | 300 | 295 | 0 | 5 | 0 | 100.0% | listed: 300 |
| urlhaus | url | 36664 | 34246 | 0 | 2418 | 0 | 100.0% | malware_download: 36662, c2: 2 |
| tranco | domain_list | 1000000 |  |  |  | 0 |  | domains, ranked |
| phishing_link_pattern | url | 1000 | 792 | 206 | 208 | 1 | 100.0% | phishing: 500, legitimate: 499, ph phishing: 1 |
| iscx_url_2016_features | feature_only | 511331 |  | 275835 |  |  |  | 5 classes incl. spam; no URL strings |

Archives and extracted contents are counted once. `with scheme` is the share of URLs written with `http(s)://`.

## Archives

| Archive | Member | CRC ok | Status |
|---|---|---|---|
| safeshield_url_dataset_downloader/archive (1).zip | malicious_phish.csv | True | extracted |
| safeshield_url_dataset_downloader/archive (3).zip | new_data_urls.csv | True | extracted |
| safeshield_url_dataset_downloader/datasets/raw/urls/benign/tranco/top-1m.csv.zip | top-1m.csv | True | already extracted by the downloader; counted once |
| safeshield_url_dataset_downloader/url+reputation.zip | url_svmlight.tar.gz | True | integrity checked by reading every member; vectors not written (no URL strings) |

## Problems found

- No file is an HTML error page, empty or truncated. `combined_reduced.json` contains HTML because its records are web pages.
- Byte-identical duplicates: All_BestFirst_test (1).csv, All_BestFirst_test (2).csv, All_BestFirst_test.csv; Defacement_Infogain (1).csv, Defacement_Infogain.csv; Phishing_Infogain_test (1).csv, Phishing_Infogain_test.csv.
- `phishing_link_pattern` has one record labelled `ph phishing` (a typo); it is left unmapped.
- The downloader's registry lists URLhaus and the Kaggle set as failed, but both are on disk; it doesn't list `archive (3).zip`, the ISCX feature files or `url+reputation.zip`. Five sources really are missing (registry errors in `repository_and_dataset_inventory.md`).
