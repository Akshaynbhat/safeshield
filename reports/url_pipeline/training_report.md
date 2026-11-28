# Training, calibration and thresholds (Phases 9–10)

Model `url-charlr-2026.11.28`, saved in `models/url_detection/url-charlr-2026.11.28/`:

- `model.npz` holds the weights (5.35 MB, SHA-256 `cc8923ad…71cd`, checked at load).
- `metadata.json` holds the settings, lines and environment.

Its status is `candidate`. No existing model was overwritten: the app's older URL model in `backend/text/` is
untouched and still runs. Every figure here is on **validation**. The test split was not read for any choice
(`independent_evaluation.md` covers it).

## Data

| Split | Rows | Malicious | Use |
|---|---:|---:|---|
| Train | 791,539 | 395,267 | Fitting |
| Validation | 158,762 | 83,021 | Regularisation, calibration (half), thresholds, fusion rule |
| Test | 198,469 | 117,048 | Final evaluation only (logged reads) |

All three are split by registered domain. The data build is described in `data_split_report.md` and
`label_mapping.md`.

## Model

| | |
|---|---|
| Input | The normalised address, with no scheme, `www.` or closing slash, lower-cased (`backend.text.url_model.normalize`). The scheme was left out because in these datasets it differs by label for collection reasons (`data_quality_report.md`). |
| Features | Character 3–5-grams, hashed to 2^20 (MurmurHash3, no sign flip), sublinear TF-IDF, L2 norm |
| Classifier | Logistic regression by SGD, log loss, averaged weights, up to 20 epochs, seed 20261128 |
| Chosen from | Five baselines on a 300k sample (`model_selection.md`, `baseline_comparison.md`) |
| Regularisation | α 3e-7 against 1e-6. Validation PR-AUC was 0.9676 against 0.9664, and recall at 1% FPR was 67.5% against 66.8%. α 3e-7 was kept. |
| Time | 63.7 s in all on the CPU (vectorising 20.4 s, fitting 20.2 s) |
| At run time | Pure Python with NumPy: `char_hashing.py` reproduces scikit-learn's hashing exactly, as tested in `test_char_hashing.py`. The app doesn't import scikit-learn. |

Validation at the High line: PR-AUC 0.968, ROC-AUC 0.961, recall 67.5%, FPR 1.00%, precision 0.987.

| Category (validation) | Recall at High |
|---|---:|
| Phishing | 66.7% |
| Defacement | 68.3% |
| Malware | 82.8% |

| Source (validation) | Recall | FPR |
|---|---:|---:|
| ealvaradob | 69.8% | 0.47% |
| PhiUSIIL | 61.7% | 1.65% |
| Kaggle | 65.5% | 3.42% |

## Calibration

The calibration step is Platt scaling on the raw margin, fitted on one half of validation and checked on the other
(a 0.988, b 0.132).

| Held-out half | ECE | Brier |
|---|---:|---:|
| Before | 0.0075 | 0.0775 |
| After | 0.0073 | 0.0776 |

The raw margin was already close to calibrated, and scaling changes it little. On test, ECE is 0.010.

The score is calibrated for a mix in which about half the URLs are malicious. It is **not** the chance that a link a
person receives is malicious. The app says this next to the score.

## Thresholds

All lines were chosen on validation genuine URLs:

| Line | Value | Rule |
|---|---:|---|
| High | 0.9029 | At most 1% of genuine URLs reach it |
| Moderate | 0.8407 | At most 2% (see below) |
| High, popular domains (Tranco top 10k) | 0.9207 | At most 1% of genuine popular-domain URLs reach it |
| Moderate, popular domains | 0.8511 | At most 2% of genuine popular-domain URLs reach it, and no lower than Moderate |

Popular domains get their own lines. At the global High line, 1.39% of their genuine URLs were flagged; at their own
line, 0.99%.

`training_metrics.json` records the first Moderate line, 0.7402 (4%). `select_fusion.py` replaced it in
`metadata.json` with 0.8407 once the app's fusion was measured. The weights were not changed.

## Joining the app (`select_fusion.py`, `src/url_detection/fusion.py`)

The app's link risk keeps its existing host rules:

- An address alone never reads Critical (cap 0.75).
- Short links can't be judged.
- The classifier's High maps to a link risk of 0.6–0.75 and its Moderate to 0.3–0.59.
- The app takes the larger of the old and new risks.

Three policies for popular domains and platforms were compared, each at three Moderate targets, all on validation. The
limits come from the app's current behaviour on the same URLs:

- High FPR at most 1%.
- Moderate-or-above FPR at most 2.5%.
- Hard-negative High FPR at most 1%.
- No host kind with 500 or more genuine URLs sees its Moderate-or-above FPR rise by more than 2 points.
- The app's contract tests must pass.

| Variant (validation) | High recall / FPR | Mod+ recall / FPR | Worst per-kind Mod+ rise | Within limits |
|---|---:|---:|---:|---|
| App before this work | 34.9% / 0.44% | 44.5% / 1.33% | | |
| Moderate 4%, popular capped | 58.2% / 0.98% | 80.0% / 5.01% | +4.4 pts | No |
| Moderate 4%, older model on popular | 58.2% / 0.98% | 76.7% / 3.62% | +3.6 | No |
| Moderate 2%, popular capped | 58.2% / 0.98% | 74.9% / 3.05% | +2.2 | No |
| Moderate 2%, older model on popular | 58.2% / 0.98% | 72.2% / 2.36% | +1.6 | No (fails the platform contract) |
| **Moderate 2%, older model on popular and platforms** | **58.2% / 0.98%** | **67.6% / 2.35%** | **+1.6** | **Yes, chosen** |
| Moderate 1.5%, older model on popular and platforms | 58.2% / 0.98% | 66.0% / 2.07% | +1.2 | Yes |

The script picks the passing variant with the best Moderate-or-above recall. Hard-negative High FPR was 0.30% for every
variant.

The first selection (`fusion_selection_run1.json`) had no per-kind limit or contract check. Its rule let the classifier
count on shared platforms, which `independent_evaluation.md` explains.

## Reproduce

```
.venv312\Scripts\python -m src.url_detection.training.benchmark --sample 300000
.venv312\Scripts\python -m src.url_detection.training.train
.venv312\Scripts\python -m src.url_detection.training.select_fusion --write
```

`train.py` refuses to overwrite an existing model folder. `select_fusion.py --write` changes only the lines and
`app_fusion` in `metadata.json`, and refuses if no variant passes.
