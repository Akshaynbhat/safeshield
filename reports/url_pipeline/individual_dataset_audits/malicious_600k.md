# malicious-600k (Hugging Face, bgspaditya)

- Id: `malicious_600k`
- Origin: https://huggingface.co/datasets/bgspaditya/malicious-600k
- Kind: url
- Composition: compilation; mapping in README
- Licence: MIT (README)
- Collection time: unknown
- Files: `safeshield_url_dataset_downloader/datasets/raw/urls/malicious/malicious_600k/train.csv`, `safeshield_url_dataset_downloader/datasets/raw/urls/malicious/malicious_600k/val.csv`, `safeshield_url_dataset_downloader/datasets/raw/urls/malicious/malicious_600k/test.csv`
- Notes: Its own train/val/test split is ignored: splits are rebuilt across all sources.

## Measured

```json
{
  "records": 640993,
  "missing_url": 0,
  "missing_label": 0,
  "malformed_host": 77,
  "with_scheme_share": 0.2775,
  "contains_angle_brackets": 46,
  "exact_duplicates": 6,
  "normalized_duplicates": 9428,
  "unique_normalized": 631565,
  "original_labels": {
    "0": 427982,
    "1": 95308,
    "3": 94058,
    "2": 23645
  },
  "length_median": 47,
  "length_p99": 232,
  "seconds": 4.6
}
```

## Sample records (defanged)

- label `0`: `msn[.]foxsports[.]com/mlb/story/National-League-capsules-62051420`; `whosdatedwho[.]com/tpx_58350/benjamin-kowalewicz/photo`; `interweavestore[.]com/Knitting/Patterns/Notre-Dame-De-Grace[.]html`; `boardreader[.]com/thread/Lynda_Bellingham_Sweeney_Topless_Pokie_M_99c1Xbhqq[.]html`
- label `1`: `hxxp://www[.]westlondongmpresources[.]org[.]uk/Cruising/View-all-products[.]html`; `hxxp://hayalmutfak[.]com/projelerimiz/projelermz/burkucu[.]html`; `hxxp://puracolombia[.]com/en/location`; `hxxp://www[.]proagroin[.]org/es/servicios/servicios[.]html?tmpl=component&print=1&page=`
- label `3`: `www[.]topix[.]com/rss/business/glass[.]xml`; `chesterfieldhypnosis[.]com`; `www[.]spacious[.]com/dtr/open/menu/main[.]html`; `www[.]visi[.]com/~snowfall/InteractionPatterns[.]html`
- label `2`: `hxxp://37[.]49[.]226[.]232/SBIDIOT/arm7`; `hxxp://www[.]govfvglobal[.]com/server/homedomain/securefiles/1`; `hxxps://mitsui-jyuku[.]mixh[.]jp/uploads/731q2w3ez1x2c3[.]exe`; `hxxp://ggbc[.]com[.]br/sgd/includes/xml/index1[.]php`

## Label mapping (declared, checked in label_validation_report.md)

- `0` -> benign
- `1` -> defacement
- `2` -> malware
- `3` -> phishing
