# Label validation (Phase 5)

Label meanings were decided from evidence, not from column names. References: Kaggle's written categories and the three 28 November threat feeds (always malicious), on the very same normalised URLs; ealvaradob (which states 1 = phishing and says its URLs come from harisudhan411) for that set only; and how often a value's domains are among Tranco's 10,000 most popular.

## harisudhan411 (`status`)

| Value | Records | On top-10k domains | Kaggle/feeds overlap | ealvaradob overlap |
|---|---|---|---|---|
| 0 | 394977 | 2.5% | {"reference_malicious": 4674, "reference_benign": 43773} | {"ealvaradob_phishing": 394948, "ealvaradob_benign": 29} |
| 1 | 427009 | 34.4% | {"reference_malicious": 48090, "reference_benign": 344867} | {"ealvaradob_benign": 426989, "ealvaradob_phishing": 20} |

Decided: `0` phishing, `1` benign (99.99% agreement with ealvaradob on 821,986 shared URLs, and `1` sits on popular domains 14 times as often). Kaggle can't settle it: on these URLs Kaggle is mostly wrong (below).

## PhiUSIIL (`label`)

| Value | Records | On top-10k domains | Kaggle/feeds overlap | ealvaradob overlap |
|---|---|---|---|---|
| 0 | 100945 | 5.6% | {"reference_malicious": 2333, "reference_benign": 1} | {} |
| 1 | 134850 | 2.5% | {"reference_benign": 1167, "reference_malicious": 16} | {} |

Decided: `0` phishing (2,333 of 2,334 matches are malicious, mostly PhishTank), `1` benign (1,167 of 1,183). PhiUSIIL's genuine sites are less often top-10k than the abused hosting its phishing uses, so popularity is not used for it.

## Declared mappings checked

| Source:value | Records | On top-10k domains | Kaggle/feeds overlap | ealvaradob overlap |
|---|---|---|---|---|
| malicious_600k:0 | 427982 | 31.7% | {"reference_benign": 423756} |  |
| malicious_600k:1 | 95308 | 0.1% | {"reference_malicious": 95308} |  |
| malicious_600k:2 | 23645 | 7.3% | {"reference_malicious": 23644} |  |
| malicious_600k:3 | 94040 | 21.7% | {"reference_malicious": 89946} |  |

malicious-600k matches Kaggle almost row for row: it is a cleaned copy of it, so it adds almost no new URLs.

## Conflicts

94,589 distinct URLs carry opposite labels in different sources. They are `uncertain` and excluded from every split.

| Sources listing the URL | Conflicting URLs |
|---|---|
| ealvaradob_urls + kaggle_malicious_phish + malicious_600k + phishing_legit_urls | 94342 |
| ealvaradob_urls + phishing_legit_urls + phiusiil | 97 |
| ealvaradob_urls + kaggle_malicious_phish + phishing_legit_urls | 67 |
| phiusiil | 40 |
| ealvaradob_urls + phishing_legit_urls | 23 |
| kaggle_malicious_phish + malicious_600k + phiusiil | 11 |
| ealvaradob_urls + kaggle_malicious_phish + malicious_600k + phishing_legit_urls + phiusiil | 4 |
| phishtank + phiusiil | 4 |
| ealvaradob_urls + phiusiil | 1 |

Almost all are Kaggle (and its copy, malicious-600k) against ealvaradob/harisudhan. 40 conflicting URLs were read by hand; every one was labelled wrongly by Kaggle: obvious phishing such as `paypal[.]com[.]cgi[.]bin[.]webscr[.]cmd[.]login…` marked benign, and pages such as `news[.]bbc[.]co[.]uk/1/hi/technology/…` or `cs[.]rice[.]edu/…` marked phishing. On the URLs Kaggle shares with ealvaradob, Kaggle's `phishing` label disagrees 48,067 times and agrees 4,141 times. The 35,275 Kaggle-only `phishing` rows looked mostly right in a 25-row sample and are kept, but Kaggle is the noisiest source and is evaluated separately. They were not relabelled: excluding them is the conservative choice.

Label confidence is null everywhere: no source states one, and none is invented.
