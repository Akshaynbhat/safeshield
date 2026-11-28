# Baseline comparison (Phase 8)

`src/url_detection/training/benchmark.py`, 28 November 2026, raw results in `baseline_results.json` (109 s in total).

- **Same data for every model:** a deterministic 300,313-row sample of the training split (49.9% malicious, picked by
  hashing each URL), and the full validation split: 158,762 URLs on 81,634 domains, none of them seen in training, 52.3%
  malicious. **The test split was not read.**
- **Input:** the normalised address (no scheme, no `www.`, no closing slash) for every model, because those differ by label
  only through how sources were collected (`data_quality_report.md`).
- **Threshold:** each model's threshold flags 1% of validation benign URLs. That fixes the false-positive rate, so models are
  compared on what they catch at it. PR-AUC and ROC-AUC don't depend on a threshold.
- **Hard negatives (337):** validation benign URLs on Tranco top-10k domains whose address contains login, account, verify,
  pay, secure, update, password or billing.

| Model | PR-AUC | ROC-AUC | Precision | Recall | F1 | FPR | FNR | Hard-negative FPR | Train time | Single URL |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A char TF-IDF + logistic, α 1e-6 | **0.9636** | **0.9561** | 0.986 | **0.651** | **0.785** | 1.0% | 34.9% | 8.9% | 19 s | 0.31 ms (pure Python) |
| A, α 3e-6 | 0.9608 | 0.9530 | 0.986 | 0.632 | 0.770 | 1.0% | 36.8% | 10.4% | 19 s | 0.31 ms |
| A, α 1e-5 | 0.9535 | 0.9445 | 0.985 | 0.591 | 0.739 | 1.0% | 40.9% | 9.5% | 19 s | 0.33 ms |
| B char TF-IDF + linear SVM, C 0.5 | 0.9628 | 0.9552 | 0.986 | 0.641 | 0.777 | 1.0% | 36.0% | 4.5% | 18 s | n/a |
| B, C 0.1 | 0.9605 | 0.9528 | 0.986 | 0.624 | 0.764 | 1.0% | 37.6% | 9.2% | 16 s | n/a |
| C LightGBM, 46 engineered features | 0.9317 | 0.9187 | 0.982 | 0.495 | 0.659 | 1.0% | 50.5% | 14.0% | 40 s | 17.6 ms |
| D char TF-IDF + engineered, logistic, α 3e-6 | 0.9432 | 0.9360 | 0.983 | 0.533 | 0.692 | 1.0% | 46.7% | 16.3% | 54 s | n/a |
| D, α 1e-5 | 0.9434 | 0.9336 | 0.983 | 0.517 | 0.677 | 1.0% | 48.3% | 16.0% | 61 s | n/a |
| E app's current URL model (reference) | 0.8869 | 0.8503 | 0.979 | 0.431 | 0.599 | 1.0% | 56.9% | **1.8%** | n/a | 0.07 ms |

Precision here reflects a validation set that is half malicious, not a real inbox.

## By category and source (recall at the 1% line; benign rows show their false-positive rate)

| Model | Phishing | Defacement | Malware | PhishTank recall | FPR ealvaradob | FPR PhiUSIIL | FPR Kaggle |
|---|---:|---:|---:|---:|---:|---:|---:|
| A α 1e-6 | 63.7% | 69.0% | 79.6% | 85.0% | 0.49% | 1.81% | 2.63% |
| B C 0.5 | 63.4% | 64.5% | 79.3% | 84.0% | 0.42% | 2.04% | 2.44% |
| C LightGBM | 47.8% | 51.1% | 86.7% | 64.0% | 0.82% | 0.27% | 5.29% |
| D α 3e-6 | 51.4% | 57.8% | 78.9% | 87.0% | 0.73% | 0.38% | 5.63% |
| E current | 50.1% | 4.8% | 71.4% | 46.3% | 1.13% | 0.61% | 1.25% |

(Per-source rows group a URL by the first source that listed it; PhishTank has 300 validation URLs, all malicious.)

## What this shows

- **The character models (A, B) are best and almost tied.** Logistic regression edges the SVM on recall and PR-AUC; the
  SVM has fewer false alarms on the 337 hard negatives, a small set.
- **Engineered features don't help here.** LightGBM on them alone is clearly weaker. Adding them to A made it worse, not
  better (D): they move the model toward length and dot counts, which differ between sources more than between labels.
  Its most-used features were path length, TLD length, dot count and host digits.
- **The app's current model is weaker on this data overall**, misses almost all defacement (it never trained on any), and
  scores PhishTank at 46%. It has **far fewer false alarms on popular sites' login pages (1.8% against 8.9%)**, because it
  was trained on Common Crawl login pages, which none of these datasets has. Its validation numbers are not clean: some
  validation URLs may be in its training data.
- No neural model was tried: the linear character model trains in 19 s and scores a URL in a third of a millisecond, and
  nothing here suggests a larger model would fix the actual weakness, which is missing genuine data, not capacity.
