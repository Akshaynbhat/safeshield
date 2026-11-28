# Model selection (Phase 8)

**Selected: A, character 3-5-gram TF-IDF (hashed to 2^20) with logistic regression**, trained by SGD with averaging.

| Reason | Evidence (validation only) |
|---|---|
| Best ranking | PR-AUC 0.964, ROC-AUC 0.956: highest of all candidates |
| Best catch rate at a fixed 1% false-positive rate | 65.1% against 64.1% (SVM), 53% (combined), 50% (LightGBM), 43% (current app model) |
| Even across categories | Phishing 64%, defacement 69%, malware 80% |
| Gives probabilities | Log loss trains a probability-like margin, which Platt scaling then calibrates; an SVM margin would need the same step from a worse start |
| Cheap and dependency-free in the app | Two float32 arrays (idf and weights, 8 MB) and pure-Python hashing proven identical to training (`test_char_hashing.py`); 0.31 ms per URL; no scikit-learn at run time |
| Explainable | Each character n-gram's weight is known, so the app can show which parts of an address raised the score |

**Not chosen:**
- **B (linear SVM)** is close, and had fewer false alarms on the 337 hard negatives. That set is too small to outweigh A's
  lead elsewhere, and A's popular-domain problem is handled by stricter lines for popular domains (Phase 10) and the
  app's existing host-type rules.
- **C (LightGBM) and D (combined)** are clearly weaker.
- **Neural models** weren't needed: the measured weakness is data (no genuine login pages of popular sites), not
  model capacity.

**Choices carried forward:** regularisation went lower in the final training (α 3e-7 and 1e-6 compared), because the
weakest regularisation was best here. The final choice is made on validation again with the full 791,539-row training
split. The test split was not read for any of this.

**Known weakness at selection:** genuine login and payment pages on popular domains are flagged 8.9% of the time at the
global line. The current app model does much better there (1.8%), so the integration must not let the new model act
alone on popular domains.
