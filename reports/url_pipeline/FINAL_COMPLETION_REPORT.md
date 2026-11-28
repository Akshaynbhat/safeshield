# URL detection pipeline: final completion report

28 November 2026. Every figure here was measured and comes from a file named alongside it. All paths are relative to
the repository root.

The model is a **candidate** (`metadata.json` → `"status": "candidate"`), not production-ready:

- Its results come from public datasets, about 59% malicious.
- It hasn't been measured on the links real people receive.
- Its weights aren't in the repository.

## Task status

| Phase | Task | Status | Evidence |
|---|---|---|---|
| 0 | Repository and download folder inspected | COMPLETED | `reports/url_pipeline/repository_and_dataset_inventory.md` |
| 1 | Discovery, checksums, extraction | COMPLETED | `dataset_integrity.json`, `dataset_manifest.csv`, `data/raw_extracted/` |
| 2 | Per-dataset audits | COMPLETED | `dataset_audit.md`, `individual_dataset_audits/*.md`, `dataset_audit_results.json` |
| 3 | Normalisation to one schema | COMPLETED | `data/processed/urls/normalized/*.parquet` |
| 4 | Deduplication | COMPLETED | `deduplication_report.md` |
| 5 | Label validation and mapping | COMPLETED | `label_mapping.md`, `label_validation_report.md` |
| 6 | Leak-free split | COMPLETED | `data_split_report.md`, `data/processed/urls/splits/split_manifest.json` |
| 7 | Features | COMPLETED | `src/url_detection/features/`, 35 tests |
| 8 | Baselines and model selection | COMPLETED | `baseline_comparison.md`, `model_selection.md`, `baseline_results.json` |
| 9 | Final training | COMPLETED | `training_report.md`, `training_metrics.json`, `models/url_detection/url-charlr-2026.11.28/` |
| 10 | Calibration, thresholds, fusion rule (validation only) | COMPLETED | `training_report.md`, `fusion_selection.json` |
| 11 | Independent evaluation, error analysis, robustness | COMPLETED | `independent_evaluation.md`, `error_analysis.md`, `robustness_tests.md`, `confusion_matrix.png` |
| 12 | Integration into the app | COMPLETED | Section 21 |
| 13 | Separate-process reload, end-to-end API check, all test suites | COMPLETED | `e2e/summary.json`, Section 22 |
| 14 | This report and `PROGRESS.md` | COMPLETED | |
| — | Five sources the downloader failed to fetch | BLOCKED | Not on disk (Section 1); nothing was fetched in their place |
| — | Weights in a shared location | NOT STARTED | The repository rules forbid committing weights. The decision is the owner's |

## 1. Datasets discovered

They are in `safeshield_url_dataset_downloader/`, which the brief called "Move Safe Shield URL Dataset Downloader". There
are 75 files, all checksummed.

| Dataset | Kind | Used for training and testing |
|---|---|---|
| Kaggle malicious_phish | URLs, 4 classes | Yes |
| harisudhan411 phishing_legit_urls | URLs, binary | Yes |
| malicious_600k (`archive (3).zip`) | URLs, 4 classes | Yes (a near-copy of Kaggle) |
| PhiUSIIL | URLs, binary | Yes |
| ealvaradob phishing-dataset `urls.json` | URLs, binary | Yes |
| ealvaradob texts, webs, combined | Messages and pages | No: not URLs |
| PhishTank | URLs, verified phishing, dated | Yes |
| OpenPhish | URLs, 28 Nov feed | Yes (test only) |
| URLhaus | URLs, malware, dated | Yes |
| Tranco top 1M | Ranked domains | Popularity only: never as a benign label |
| phishing_link_pattern | Synthetic URLs | Robustness only, kept apart |
| ISCX-URL-2016 | Feature vectors | No: no URL strings |
| UCI URL Reputation | SVMlight vectors | No: no URL strings |

**BLOCKED, not on disk:**

- ISCX-URL-2016 raw URLs.
- UCI 187 through its client.
- ThreatFox.
- The Kaggle API download.
- The URLhaus endpoint the script used.

The downloader's registry wrongly lists URLhaus and Kaggle as failed: both are on disk.

## 2. Successfully extracted

| Archive | CRC check | Result |
|---|---|---|
| `archive (1).zip` → `malicious_phish.csv` | Passed | Extracted to `data/raw_extracted/` |
| `archive (3).zip` → `new_data_urls.csv` | Passed | Extracted to `data/raw_extracted/` |
| `top-1m.csv.zip` | Passed | Already extracted, counted once |
| `url+reputation.zip` | Passed, read member by member | No URL strings, so nothing was written |

The raw files were not modified.

## 3. Actual record counts

| Source | Records |
|---|---:|
| Kaggle | 651,191 |
| harisudhan | 822,010 |
| malicious_600k | 640,993 |
| PhiUSIIL | 235,795 |
| ealvaradob URLs | 835,697 |
| PhishTank | 42,416 |
| OpenPhish | 300 |
| URLhaus | 36,664 |
| Tranco | 1,000,000 domains |
| phishing_link_pattern | 1,000 |
| ISCX feature rows | 511,331 |

Source: `dataset_audit.md`.

## 4. Source information

Origins, licences as stated and download dates are per dataset in `individual_dataset_audits/` and
`dataset_manifest.csv`. Collection dates exist only for PhishTank and URLhaus. No date was invented: the others carry
`download_timestamp_basis`.

## 5. Dataset quality findings

From `data_quality_report.md` and `dataset_audit.md`:

- **Collection artifacts:**
  - Kaggle wrote 92% of genuine URLs without a scheme, against 32% of malicious ones.
  - Every PhiUSIIL genuine URL is an `https://www.` home page.
  - So models read the normalised address, and scheme features are kept out of training.
- **Near-copies:** malicious_600k ≈ Kaggle, and ealvaradob ≈ harisudhan.
- **Engineered class balance** in several sources, so no split's mix is natural.
- **Dropped records:** 85 unparseable addresses. One `ph phishing` typo was left unmapped.
- **Byte-identical files:** three groups of ISCX files.

## 6. Label normalisation decisions

The full table is in `label_mapping.md`. The evidence for the label directions is in `label_validation_report.md`.

- **harisudhan `0` = phishing.** It agrees with ealvaradob on 99.994% of shared URLs, with a popularity check.
- **PhiUSIIL `0` = phishing.** Its known phishing URLs overlap with PhishTank.
- **malicious_600k:** `0` benign, `1` defacement, `2` malware, `3` phishing.
- **URLhaus:** `c2` is other_malicious. Offline entries stay malicious.
- **Tranco** is never used as a benign label.
- **Conflicts:** 94,589 URLs had opposite labels across sources. Of 40 inspected by hand, all favoured ealvaradob over
  Kaggle. They were **excluded**, not relabelled.

## 7. Duplicate statistics

From `deduplication_report.md`:

- 3,264,982 source rows became 1,286,376 distinct normalised URLs; 1,978,606 rows were repeats.
- Near-duplicates were kept and recorded: 14,678 groups that differ only by query (118,229 URLs), and 50,395 groups that
  share a parent path.

## 8. Leakage prevention

- **Split by registered domain.** The Public Suffix List is applied, including private suffixes, and the domain is
  hashed with seed 20261128. No registered domain is in two splits (`data_split_report.md`).
- **Deduplication before splitting**, on the app's own normalisation.
- **The 28 Nov feeds are test-only.** 43,017 feed URLs on 345 domains already seen in train or validation were set aside,
  not tested.
- **Test reads are gated** by `src/url_detection/training/data.py` (a stated purpose is required) and logged in
  `test_access_log.jsonl`. There were three reads; why there were two evaluation runs is in `independent_evaluation.md`.
- **Validation only** chose the regularisation, calibration, thresholds and fusion rule.
- **Split file hashes** are recorded in `split_manifest.json` and `metadata.json`.

## 9. Split counts

| Split | URLs | Malicious | Genuine |
|---|---:|---:|---:|
| Train | 791,539 | 395,267 | 396,272 |
| Validation | 158,762 | 83,021 | 75,741 |
| Test | 198,469 | 117,048 | 81,421 |

Of the test URLs, 31,071 come only from the fresh feeds.

## 10. Models benchmarked

All on validation, at a 1% false-positive line (`baseline_comparison.md`):

| Model | PR-AUC | Recall at 1% FPR |
|---|---:|---:|
| A: char TF-IDF + logistic regression | 0.964 | 65.1% |
| B: char TF-IDF + linear SVM | 0.963 | 64.1% |
| C: LightGBM on 46 engineered features | 0.932 | 49.5% |
| D: char + engineered, logistic | 0.943 | 53.3% |
| E: the app's existing URL model | 0.887 | 43.1% |

## 11. Selected model and justification

A (`model_selection.md`):

- Best PR-AUC and recall.
- Gives calibratable probabilities.
- Explainable n-gram evidence.
- Runs in pure Python in the app (MurmurHash3 matching scikit-learn exactly, so scikit-learn isn't needed at run time).

Its known weakness at selection: it flags genuine sign-in pages on popular sites. That shaped the fusion rule.

## 12. Training configuration

- **Features:** char 3–5-grams, hashed to 2^20, sublinear TF-IDF, L2.
- **Classifier:** SGD logistic regression, α 3e-7 (chosen over 1e-6 on validation), averaged, up to 20 epochs, seed
  20261128.
- **Calibration:** Platt scaling (a 0.988, b 0.132).
- **Lines:**

  | Line | Value |
  |---|---:|
  | High | 0.9029 |
  | Moderate | 0.8407 |
  | Popular-domain High | 0.9207 |
  | Popular-domain Moderate | 0.8511 |

- Recorded in `models/url_detection/url-charlr-2026.11.28/metadata.json` and `training_report.md`.

## 13. Training duration

63.7 s on the CPU: vectorising 20.4 s, fitting 20.2 s (`metadata.json` → `training_seconds`). The benchmark took 109 s;
evaluation took 225 s for the whole test split.

## 14. Independent evaluation

Test split, from `independent_evaluation.md`. The app's link risk is from the address only; "before" is the app without
the classifier.

| | Before | After |
|---|---:|---:|
| High recall | 38.5% | 56.4% |
| High FPR | 0.42% | 0.89% |
| Moderate-or-above recall | 49.0% | 66.8% |
| Moderate-or-above FPR | 1.21% | 2.14% |

At High after: TP 65,966, FP 724, FN 51,082, TN 80,697; precision 0.989.

The classifier alone:

- PR-AUC 0.979, ROC-AUC 0.968, ECE 0.010.
- At its High line: recall 72.4%, FPR 1.11%.

## 15. False-positive analysis

From `error_analysis.md`, 724 genuine URLs read High:

- 59% are bare domains and 70% are under 30 characters.
- 95% are on ordinary hosts.
- PhiUSIIL's High FPR rose from 0.42% to 1.71%.
- Some look like label noise (`wesbanco.com`).

## 16. False-negative analysis

38,896 malicious URLs read below Moderate:

- **49% are on hosts where the app lets the older model decide or can't judge:** shared platforms 7,904, popular hosts
  7,043, short links 4,248.
- **53% are bare domains.**
- **Top domains:** mixh.jp 3,040, bit.ly 1,968, campaign-archive.com 822.

## 17. Hard positives (app at High)

| Set | App at High | Standalone model at High |
|---|---:|---:|
| Malicious on top-100k domains | 7.7% | 69.2% |
| Short, no sign-in words | 41.5% | 59.0% |
| HTTPS from current feeds | 27.0% | 66.7% |
| On shared platforms | 0% (Mod+ 47.6%) | 90.2% |

## 18. Hard negatives (share of genuine URLs flagged)

| Set | App at High | Standalone model |
|---|---:|---:|
| Popular domains with sign-in words | 0.57% | 4.9% |
| Genuine short links | 0 | 32% |
| Long URLs | 0.45% | |
| Shared platforms | 0 | |

On shared platforms, the older model's own Moderate reading is unchanged at 6.4%.

## 19. Unseen-domain performance

- **Fresh feeds on domains never seen in train or validation (31,071, all malicious):**
  - Standalone model 79.9%.
  - App at High 51.1% → 55.0%; Moderate-or-above 67.8%.
- **Everything else in the test split** is also on unseen registered domains, by construction of the split.

## 20. Model artefact locations

| What | Path |
|---|---|
| Weights | `models/url_detection/url-charlr-2026.11.28/model.npz` (5.35 MB, SHA-256 `cc8923adfb8850fc374bce2bd30e194d1b9d91a5d20dffae551433a8343c71cd`, git-ignored) |
| Settings, lines, data hashes | `models/url_detection/url-charlr-2026.11.28/metadata.json` |
| Processed data | `data/processed/urls/` (git-ignored) |
| Extracted raw data | `data/raw_extracted/` (git-ignored) |

The older model in `backend/text/` is untouched.

## 21. Integration changes

| File | Change |
|---|---|
| `src/url_detection/inference.py` | Loads the model with a SHA-256 check and scores an address with evidence. Never raises |
| `src/url_detection/fusion.py` | Fusion rule `max_legacy_decides_popular_and_platforms`, with the address capped at 0.75 |
| `backend/api/app/address.py` | `classify_address`, plus `URL_CLASSIFIER=off` |
| `backend/api/app/risk.py` | The link component takes the larger value and cites the model |
| `backend/api/app/models.py` | `UrlClassification`, and `LinkAnalysis.url_classifier` |
| `frontend/src/types.ts` and `frontend/src/case/AnalysisPanels.tsx` | A "Dedicated URL model" row |

Supporting changes:

- **Docs:** `docs/API.md`, `docs/MODELS.md`, `README.md`.
- **Config:** `.env.example` (`URL_CLASSIFIER`, `URL_CLASSIFIER_DIR`, `URL_CLASSIFIER_VERSION`), `.gitignore`.
- **Pyright** now includes the run-time URL modules. The offline scripts are left out because of library-stub errors.
- **Training-only packages** in `.venv312`: scikit-learn, pyarrow and lightgbm. The app doesn't import them.

## 22. Tests executed and actual results

| Check | Result |
|---|---|
| `.venv312\Scripts\python -m pytest backend/api/tests backend/text tests/url_detection -q` | 742 passed (697 existing, 35 URL feature and hashing, 10 integration) |
| `python -m ruff check backend src tests` | All checks passed |
| `python -m pyright` | 0 errors |
| `npm --prefix frontend run check` | 48 tests passed, build succeeded |
| `python -m src.url_detection.training.e2e_api --api http://127.0.0.1:8011` | All 8 cases passed: the same score and version from a separately loaded model and the running API, fusion as expected, never Critical alone. Plain text rejected with 422. Evidence in `reports/url_pipeline/e2e/` |
| Dashboard on http://localhost:5184 | The "Dedicated URL model" row is shown with its evidence, and the console has no errors (`e2e/dashboard_dedicated_url_model_row.jpg`) |

**Regressions:** the first fusion rule broke `test_an_ordinary_page_on_a_platform_is_not_flagged_for_being_there`. The
rule was fixed (Section 8 and `independent_evaluation.md`). There are no pre-existing failures.

## 23. Remaining limitations

- **Base rate:** measured where 59% of URLs are malicious. At a 1-in-100 base rate, most High readings from the address
  alone would be false alarms.
- **The address only:** no page, age, redirect or threat-list information is in these figures.
- **Labels** come from others' datasets. They were cross-checked but not hand-verified at scale.
- **Weights aren't in the repository.** Without them the app reports `unavailable` and behaves as before.
- **Stale reference:** the older model's PhishTank results are inflated by its training data.

## 24. Known failure cases

- **Short, unfamiliar bare domains** read High: most false alarms.
- **Random-subdomain hosting and dynamic DNS** (duckdns.org, blob.core.windows.net, beget.tech, mixh.jp) are missed.
- **Malicious pages on popular sites and shared platforms** are left to the older model, by design.
- **Standalone, the model flags real sign-in pages** (PayPal 0.999). The fusion stops this reaching people.
- **A very long Wikipedia URL** reads High in the app because of the older model (pre-existing).
- **Non-URL text** scores Moderate on the model, though the API rejects it first.

## 25. Recommended improvements

1. Add random-subdomain hosting services to `backend/text/host_kind.py`, as a reviewed app change.
2. Collect genuine sign-in and payment pages of popular sites as hard negatives, then retrain on train and validation
   only.
3. Measure at a realistic base rate on a labelled sample of real received links before any production claim.
4. Decide where the weights live: a release asset or an internal store, with the SHA-256 kept as now.
5. Retrain monthly on fresh feeds with the same domain split. Use a new test split for each version, and never reuse
   this one for tuning.
6. Consider a separate line for bare domains, chosen on validation.
