# Data split (Phases 4 and 6)

Groups are registered domains, using the Public Suffix List with its private section, so `name.vercel.app` or `name.000webhostapp.com` is its own group, while every page of `wikipedia.org` is one. A group's split comes from a seeded hash of its name: 70% train, 15% validation, 15% test. So every validation and test URL is on a domain the model never trained on.

The three current feeds (PhishTank, OpenPhish, URLhaus, downloaded 28 November 2026) never train or tune anything. Their URLs are test data whenever their domain is in neither train nor validation, which tests both new domains and a later time than most training data. Those on domains older sources put in train or validation are set aside.

| Split | URLs | Benign | Malicious | Domains | From current feeds only | Categories |
|---|---|---|---|---|---|---|
| train | 791539 | 396272 | 395267 | 380496 | 0 | phishing: 314597, benign: 396272, defacement: 67240, malware: 13423, other_malicious: 7 |
| validation | 158762 | 75741 | 83021 | 81634 | 0 | defacement: 14046, benign: 75741, phishing: 66333, malware: 2638, other_malicious: 4 |
| test | 198469 | 81421 | 117048 | 98428 | 31071 | benign: 81421, defacement: 13976, phishing: 81790, malware: 21279, other_malicious: 3 |
| excluded_fresh_on_seen_domain | 43017 | 0 | 43017 | 345 | 43017 | phishing: 23246, malware: 19771 |

- Registered domains in more than one split: 0.
- Largest domain groups: wikipedia.org (14,200), github.com (9,998), raw.githubusercontent.com (9,190), youtube.com (9,065), 000webhostapp.com (9,034), facebook.com (8,725), google.com (7,314), linkedin.com (5,175), yahoo.com (5,161), amazon.com (4,884), qrco.de (4,611), imdb.com (3,618).
- The per-source splits shipped with malicious-600k (`train/val/test.csv`) are ignored: they share domains and URLs with each other and with Kaggle.
- Synthetic robustness set: `splits/synthetic_robustness.parquet` (998 rows), never used for training or real-world claims.

## Limitations

- Test is independent of training by domain and by URL, but not by collection: the older sets were compiled the same way on both sides.
- The test's benign URLs all come from the older compilations; there is no benign data from 2026. False-positive rates are therefore measured on historical genuine URLs.
- The test has more malicious than benign URLs (the current feeds add only malicious ones), so precision there is not what a real inbox would see.
- The test split is read only by the final evaluation; every read is logged in `test_access_log.jsonl`.
