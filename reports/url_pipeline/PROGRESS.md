# URL pipeline progress

Read this first after any restart, then check the files it names: a phase is done only if its outputs exist and match.
The full write-up is `FINAL_COMPLETION_REPORT.md`.

## State (28 Nov 2026): all phases completed. Nothing is committed.

| Phase | Status | Evidence |
|---|---|---|
| 0 Discovery | COMPLETED | Folder is `safeshield_url_dataset_downloader/`. `repository_and_dataset_inventory.md` |
| 1 Discovery and extraction | COMPLETED | `audit.py` ran in 53 s: 75 files checksummed, archives CRC-checked, 2 zips extracted to `data/raw_extracted/`. `dataset_integrity.json`, `dataset_manifest.csv` |
| 2 Individual audits | COMPLETED | `individual_dataset_audits/*.md`, `dataset_audit_results.json` |
| 3–6 Normalise, labels, dedupe, split | COMPLETED | `build.py` (80 s). Train 791,539, validation 158,762, test 198,469. No domain crosses splits. Reports from `reports.py` |
| 7 Features | COMPLETED | `src/url_detection/features/`; 35 tests |
| 8 Baselines | COMPLETED | `baseline_comparison.md`, `model_selection.md`: A, char TF-IDF + logistic regression |
| 9 Training | COMPLETED | `train.py` took 63.7 s. `models/url_detection/url-charlr-2026.11.28/`, `training_metrics.json`, `training_report.md` |
| 10 Calibration, thresholds, fusion | COMPLETED | Platt scaling; `select_fusion.py --write` on validation; `fusion_selection.json` |
| 11 Independent evaluation | COMPLETED | `evaluate.py` (run 2 final, run 1 kept), `evaluate_current_app.py`, `independent_evaluation.md`, `error_analysis.md`, `robustness_tests.md`, `confusion_matrix.png` |
| 12 Integration | COMPLETED | `address.py`, `risk.py`, `models.py`, frontend row; 10 integration tests |
| 13 End-to-end check and suites | COMPLETED | `e2e_api.py` passed 8 of 8 against the API on port 8011; `e2e/`; all suites green |
| 14 Final report | COMPLETED | `FINAL_COMPLETION_REPORT.md` |

## Decisions

- **Label directions:** harisudhan411 `0` = phishing, `1` = benign; PhiUSIIL `0` = phishing, `1` = benign. Decided from
  overlap evidence (`label_validation_report.md`).
- **Conflicting labels:** 94,589 URLs with opposite labels across sources are excluded.
- **Model input:** models read the normalised address, because scheme, `www.` and the closing slash differ by label for
  collection reasons.
- **Fresh feeds:** the current feeds (28 Nov) are test-only. 43,017 of their URLs, on 345 domains seen in train or
  validation, are set aside.
- **Model:** α 3e-7.
- **Lines:**

  | Line | Value | Basis |
  |---|---:|---|
  | High | 0.9029 | 1% FPR |
  | Moderate | 0.8407 | 2% FPR, re-chosen with the fusion |
  | Popular-domain High | 0.9207 | Separate lines for popular domains |
  | Popular-domain Moderate | 0.8511 | Separate lines for popular domains |

- **Fusion rule** `max_legacy_decides_popular_and_platforms`: the older model alone decides on popular and vetted
  domains and on shared platforms. Short links can't be judged, and an address alone is capped at 0.75.

## Environment changes

- **`.venv312`:**
  - pip was added with `ensurepip`.
  - Installed for training only: scikit-learn 1.9.1, pyarrow 26.0.1 and lightgbm 4.7.0, with joblib, threadpoolctl,
    narwhals and cloudpickle.
  - NumPy stayed at 2.5.5. The app doesn't import the new packages.
- **`.gitignore`** now covers the download folder, `data/processed/`, `data/raw_extracted/` and the model weights.
- **`pyrightconfig.json`** includes `src/url_detection/inference.py`, `fusion.py` and `features/`. The offline training
  scripts are left out because of library-stub errors.

## Commands run

1. `.venv312\Scripts\python -m src.url_detection.data_processing.audit`
2. `.venv312\Scripts\python -m src.url_detection.data_processing.build` (three runs: a pyarrow multi-thread error, then a
   split rule fix, then a label rule fix)
3. `.venv312\Scripts\python -m src.url_detection.data_processing.reports`
4. `.venv312\Scripts\python -m src.url_detection.training.benchmark --sample 300000`
5. `.venv312\Scripts\python -m src.url_detection.training.train`
6. `.venv312\Scripts\python -m src.url_detection.training.select_fusion --write` (run 1, then run 2 with a per-kind limit
   and contract check)
7. `.venv312\Scripts\python -m src.url_detection.training.evaluate` (test read 1, then read 2 after the rule change)
8. `.venv312\Scripts\python -m src.url_detection.training.evaluate_current_app` (test read 3: the before figures, choosing
   nothing)
9. `.venv312\Scripts\python -m src.url_detection.training.e2e_api --api http://127.0.0.1:8011` (server from the
   `api-review-8011` entry in `.claude/launch.json`: offline, threat feeds off)
10. `.venv312\Scripts\python -m pytest backend/api/tests backend/text tests/url_detection -q`: 742 passed
11. `python -m ruff check backend src tests`: clean. `python -m pyright`: 0 errors. `npm --prefix frontend run check`:
    48 passed, build succeeded

## Errors and recoveries

- **Downloader registry out of date:** it lists URLhaus and the Kaggle set as failed, yet both are on disk. The files,
  not the registry, were audited.
- **Little free memory:** 3.1 GB was free at the start, so every reader streams.
- **pyarrow:** an ordered aggregation failed with threads on. Fixed with `use_threads=False`.
- **Split rule:** fresh-only URLs were being dropped by hash bucket. Fixed so they go to test unless their domain is
  already in train or validation.
- **Popularity check:** it wrongly dropped PhiUSIIL. It is now limited to harisudhan.
- **Real PayPal sign-in page scored 0.999:** the older model now decides on popular domains.
- **App contract test failed after test run 1:** a genuine pytorch.github.io page read Moderate.
  - Validation showed an 18% Moderate FPR on shared platforms.
  - The rule changed, and a per-kind limit and contract check were added.
  - The test split was read again; both runs are kept.
- **`select_fusion.py` wrote metadata even when no variant passed.** It now refuses.
- **The shell mangled a frontend template string.** Repaired.

## Remaining work (not started, needs the owner)

- Commit and push (not done: the repository rules require the owner to ask).
- Decide where the weights are kept.
- Measure on real received links at a realistic base rate.
- Make the host-list changes suggested in `error_analysis.md`.
