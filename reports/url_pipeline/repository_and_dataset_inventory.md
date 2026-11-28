# Repository and dataset inventory (Phase 0)

28 November 2026. Inspected before any production code changed.

## The application, as it relates to URLs

| Part | Where | What it does today |
|---|---|---|
| Entry | `POST /api/cases/analyze` (`backend/api/app/main.py`) | Text and/or a URL. A link found in text is checked too (`_message_link`) |
| Link checks | `backend/text/links.py` `investigate_link` | Address rules, lookalike brands, threat feeds, and (with consent) redirects, domain age, page fetch |
| Host model | `backend/text/link_model.py` | Logistic model on the host name |
| URL model | `backend/text/url_model.py` + `url_model.npz` | SGD logistic regression on 2^20 hashed host/path character 3-5-grams and structural tokens; Platt-calibrated; lines per kind of host. Trained 25 Nov 2026 on PhreshPhish, PhishTank, Phishing.Database, Common Crawl (`evaluation/results/url_model_train.json`) |
| Who runs a host | `backend/text/host_kind.py`, `domains.py` | Shortener, shared platform, popular, vetted, ordinary; registered domain with the Public Suffix List (offline) |
| Scoring an address | `backend/api/app/address.py` | The URL model's score counts at High only above a per-host-kind line, never Critical from an address alone, at most Moderate on shared platforms; short links and platform IDs are "can't judge" |
| Fusion | `backend/api/app/risk.py` `_link`, `build_unified_risk` | The link component, with threat lists and live signs |
| Decision | `backend/api/app/decision.py` | Final classification, explanation, uncertainty (28 Nov) |
| Training / evaluation | `backend/text/train_url_model.py`, `collect_url_data.py`, `evaluation/run_url_real_eval.py` | Its locked test set is a final set and is not re-run here (project rule) |
| Frontend | `frontend/src/case/*` | Shows `link_analysis`, its signs and scores |

There is no OCR, image or email-file input in this project (typed text and links only), so the brief's "preserve OCR and image
detection" has nothing to act on.

**Must be preserved:** the API contracts, the host-kind caps (a URL alone never reads Critical; shared platforms at most
Moderate), the "can't judge" handling of short links, the legacy model file, and all 697 backend and 48 frontend tests.

## The dataset folder

The brief names "Move Safe Shield URL Dataset Downloader"; the folder on disk is `safeshield_url_dataset_downloader/`
(2.1 GB, 969 files of which 894 are its own Python virtual environment, ignored). 75 data and metadata files were
inventoried with SHA-256 (`dataset_integrity.json`). Nothing in it was run.

| Found | Files | URL strings? |
|---|---|---|
| Kaggle malicious URLs (`archive (1).zip` → `malicious_phish.csv`) | 1 archive | Yes |
| Phishing and legitimate URLs, harisudhan411 (`archive (3).zip` → `new_data_urls.csv`) | 1 archive | Yes |
| malicious-600k (Hugging Face) | train/val/test CSV | Yes |
| PhiUSIIL (UCI 967) | features.csv (with `URL`), targets.csv | Yes |
| ealvaradob phishing dataset | urls.json (URLs); texts, webs, combined (emails, SMS, HTML, mixes) | urls.json only |
| PhishTank online-valid (28 Nov 2026) | 1 CSV | Yes |
| OpenPhish feed (28 Nov 2026) | 1 TXT | Yes |
| URLhaus recent (28 Nov 2026) | 1 CSV | Yes |
| Tranco top 1M | ZIP and its extracted CSV | Domains only |
| Phishing Link Pattern (Hugging Face) | 1 JSONL | Yes, synthetic |
| ISCX-URL-2016 lexical features | 24 CSVs in the folder root | No |
| UCI URL Reputation | `url+reputation.zip` (SVMlight) | No |
| Downloader's own files | script, requirements, README, manifests, Hugging Face cache metadata | n/a |

**The downloader's registry is out of date:** it lists URLhaus and the Kaggle set as failed, but both are on disk (added by
hand later), and it doesn't mention `archive (3).zip`, the ISCX files or `url+reputation.zip`. Five sources really are
missing: ISCX-URL-2016 raw URLs, UCI 187 through its client, ThreatFox, the Kaggle download through its API, and the
URLhaus endpoint the script used.
