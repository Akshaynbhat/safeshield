# Malicious URLs dataset (Kaggle, sid321axn)

- Id: `kaggle_malicious_phish`
- Origin: https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset
- Kind: url
- Composition: compilation of earlier sets (ISCX-URL-2016, PhishTank, PhishStorm, malware domain lists)
- Licence: CC0 per its Kaggle page (not re-read here)
- Collection time: unknown
- Files: `safeshield_url_dataset_downloader/archive (1).zip`
- Notes: Arrived as 'archive (1).zip'. The downloader's registry marks the Kaggle source as failed; this file was added by hand.

## Measured

```json
{
  "records": 651191,
  "missing_url": 0,
  "missing_label": 0,
  "malformed_host": 78,
  "with_scheme_share": 0.2887,
  "contains_angle_brackets": 47,
  "exact_duplicates": 10072,
  "normalized_duplicates": 19498,
  "unique_normalized": 631693,
  "original_labels": {
    "benign": 428103,
    "defacement": 96457,
    "phishing": 94111,
    "malware": 32520
  },
  "length_median": 49,
  "length_p99": 199,
  "seconds": 10.9
}
```

## Sample records (defanged)

- label `phishing`: `br-icloud[.]com[.]br`; `signin[.]eby[.]de[.]zukruygxctzmmqi[.]civpro[.]co[.]za`; `hxxp://www[.]marketingbyinternet[.]com/mo/e56508df639f6ce7d55c81ee3fcd5ba8/`; `hxxps://docs[.]google[.]com/spreadsheet/viewform?formkey=dGg2Z1lCUHlSdjllTVNRUW50TFIzSkE6MQ`
- label `benign`: `mp3raid[.]com/music/krizz_kaliko[.]html`; `bopsecrets[.]org/rexroth/cr/1[.]htm`; `hxxp://buzzfil[.]net/m/show-art/ils-etaient-loin-de-s-imaginer-que-le-hibou-allait-faire-ceci-quand-ils-filmaient-2[.]html`; `espn[.]go[.]com/nba/player/_/id/3457/brandon-rush`
- label `defacement`: `hxxp://www[.]garage-pirenne[.]be/index[.]php?option=com_content&view=article&id=70&vsig70_0=15`; `hxxp://adventure-nicaragua[.]net/index[.]php?option=com_mailto&tmpl=component&link=aHR0cDovL2FkdmVudHVyZS1uaWNhcmFndWEubmV0L2luZGV4LnBocD9vc`; `hxxp://www[.]pashminaonline[.]com/pure-pashminas`; `hxxp://www[.]ikenmijnkunst[.]nl/index[.]php/exposities/exposities-2006`
- label `malware`: `hxxp://www[.]824555[.]com/app/member/SportOption[.]php?uid=guest&langx=gb`; `hxxp://9779[.]info/%E5%84%BF%E7%AB%A5%E7%AB%8B%E4%BD%93%E7%BA%B8%E8%B4%B4%E7%94%BB/`; `hxxp://9779[.]info/%E6%A0%91%E5%8F%B6%E7%B2%98%E8%B4%B4%E7%94%BB/`; `hxxp://9779[.]info/%E5%8F%A4%E4%BB%A3%E4%BA%8C%E5%8D%81%E5%9B%9B%E5%AD%9D%E5%B8%83%E8%B4%B4%E7%94%BB/`

## Label mapping (declared, checked in label_validation_report.md)

- `benign` -> benign
- `phishing` -> phishing
- `malware` -> malware
- `defacement` -> defacement
