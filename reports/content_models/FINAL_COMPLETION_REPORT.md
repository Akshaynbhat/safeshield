# Email and website HTML models: completion report

29 November 2026. This extends the existing SafeShield URL pipeline with two models:

- an **email phishing model**;
- a **website HTML phishing model**.

The URL model is unchanged and still passes its end-to-end check. Every figure here was measured, and each comes from
the file named beside it.

Neither new model is production-ready:

- **Public data only.** Both are measured on public datasets, not on this app's users.
- **Different eras.** The email model's legitimate mail is from 1999–2003.
- **Shown, not scored.** In the app both are shown but not scored.

Full detail is in:

- `reports/email_pipeline/EMAIL_MODEL_REPORT.md`
- `reports/html_pipeline/HTML_MODEL_REPORT.md`
- `reports/content_models/dataset_inventory.md`

## A. Dataset audit

The folder is `SafeShield_Email_HTML_Datasets/`, inside the repository rather than in `Downloads/` as the brief said.
It holds 6.1 GB in 1,745 files, is git-ignored, and was read only as data.

| Dataset | Format | Usable | Labels | Decision |
|---|---|---:|---|---|
| Nazario | mbox (2004–2025) | 5,751 | phishing | Email train, validation and test |
| SpamAssassin | tar.bz2 of RFC 822 | 6,951 ham, 3,794 spam | easy, hard ham, spam | Ham for training and test; spam evaluation only |
| Enron | tar.gz maildir | 7,414 sampled | legitimate | Email train, validation and test |
| Ling-Spam (bare) | tar.gz of pre-processed text | 2,412 + 481 | legit, spam | Cross-corpus check only |
| PhishingEmailCuratedDatasets_Cleaned | 53 numeric features (npy/npz), no bodies | 0 | "phishing" includes spam | Not used |
| Fraudulent_Email_Corpus | **empty folder** | 0 | | Not available |
| Cyber_Sakhi | an **application repo**, not a corpus | 0 | | Not used |
| PhreshPhish `data/` | **empty** | 0 | | |
| PhreshPhish `benchmark/` | SHA-256 ID lists only, **no HTML** | 0 | | Documented |
| PhreshPhish Parquet, downloaded with approval (8 of 77 files, 3.9 GB) | url, html, label, target, date, lang | 71,846 | phish, benign | HTML train, validation and test |
| `webs.json` (from the URL work) | HTML, no addresses | 15,756 | 0 / 1 | HTML cross-dataset check |
| Phish discovery database (Phishpedia) | screenshots, some HTML; `data.zip` **password-protected** | 20 phishing pages | phish | Hard positives; the encrypted archive was not opened |
| `targetlist_fit.tar` (Phishpedia) | logos plus 181 brand homepages | 181 | genuine | Hard negatives |
| `Unconfirmed 145457.crdownload` | an unfinished **personal AI-chat export** | | | **Not read, not used**: private data, which you may want to move or delete |

**Quality issues found:**

- **Era and format confounds.**
  - Phishing email is 94% HTML, against 1.3% of the legitimate mail.
  - Legitimate mail is 1999–2003.
  - Phishing has authentication headers (41%) that the other corpora lack.
- **Undecoded MIME subjects.**
- **Corpus fingerprints:** Enron Notes addresses, `monkey.org`, RSS item lines.
- **Spam labelled as phishing** in the curated set.
- **Phishing-kit reuse** across thousands of HTML pages.
- **Free hosting** that is almost never genuine in PhreshPhish.

All are documented, and the fixable ones were fixed before any model was chosen.

## B. Email model: `email-tfidf-svm-2026.11.29`

**Taxonomy:** phishing, legitimate and spam. Spam is never a training label of either class
(`reports/email_pipeline/label_taxonomy.md`).

**Leakage control:**

- Exact and near-duplicate merging (SimHash plus 5-shingle Jaccard ≥ 0.7).
- Groups by thread, sender (legitimate only) and content.
- Phishing split by time (test 2024–2025, validation 2023).
- Legitimate mail split by group hash.
- Test read once and logged.

| Split | Phishing | Legitimate |
|---|---:|---:|
| Train | 3,460 | 5,727 |
| Validation | 412 | 1,508 |
| Test | 795 | 4,024 |
| Evaluation-only sets | | 1,788 spam; 2,407 legitimate and 468 spam from Ling-Spam |

**Architecture experiments** (validation): TF-IDF with logistic regression and with linear SVM, word-only TF-IDF, random
forest, gradient boosting, LightGBM on 29 engineered features, a hybrid TF-IDF plus features model, and DistilBERT
fine-tuned on the RTX 4050 (3 epochs, fp16, 1.8 GB peak, 258 s).

**Selected: word 1–2-gram plus character 3–5-gram TF-IDF with a linear SVM, C 0.5.**

- Platt-calibrated on half of validation.
- High line at 1% of validation legitimate mail, Moderate line at 3%.
- Trained on the CPU: 16.7 s vectorising, 1.4 s fitting.

**Test** (`reports/email_pipeline/evaluation_results.json`):

| Measure | At High | At Moderate |
|---|---:|---:|
| Accuracy | 0.983 | |
| Precision / recall / F1 | 0.934 / 0.967 / 0.951 | recall 0.986 |
| Macro-F1 | 0.970 | |
| False-positive rate | 1.34% | 4.85% |
| False-negative rate | 3.27% | |

- **Ranking:** PR-AUC 0.989, ROC-AUC 0.996. **Calibration error:** ECE 0.004.
- **Speed:** 2.4 ms per message to score, 11.8 ms from raw email.
- **Size:** 2.9 MB.

**Artifacts:** `models/email_detection/email-tfidf-svm-2026.11.29/`. The `model.npz` is git-ignored; `metadata.json`
holds the version, data hashes, lines, calibration, environment and weights checksum.

## C. Website HTML model: `html-hybrid-2026.11.29`

**Leakage control:**

- Exact deduplication.
- Groups by registered domain plus near-duplicate pages (Jaccard ≥ 0.8).
- Validation is the groups first seen from June 2025.
- Test is PhreshPhish's later files (Sep–Dec 2025). Headline figures use only pages whose domain and kit are unseen.
- Test read once and logged.

| Split | Genuine | Phishing |
|---|---:|---:|
| Train | 20,320 | 15,700 |
| Validation | 4,887 | 1,950 |
| Test, unseen | 7,482 | 4,195 |
| Test, seen group (reported apart) | 6,267 | 3,755 |

**Architecture experiments** (validation): text TF-IDF with logistic regression and with linear SVM; LightGBM, random
forest and gradient boosting on 54 structural features; markup-token TF-IDF; DistilBERT on page text (GPU, 2 epochs);
two stacked hybrids.

**Selected:** LightGBM (31 leaves, 600 trees) on the structural features plus out-of-fold text and markup scores.

- Platt-calibrated.
- High line at 1% of validation genuine pages, Moderate line at 3%.
- Trained in 380 s on the CPU.

**Test, unseen pages** (`reports/html_pipeline/evaluation_results.json`):

| Measure | At High | At Moderate |
|---|---:|---:|
| Accuracy | 0.868 | |
| Precision / recall / F1 | 0.968 / 0.654 / 0.780 | recall 0.738 |
| Macro-F1 | 0.843 | |
| False-positive rate | 1.22% | 3.05% |

- **Ranking:** PR-AUC 0.942, ROC-AUC 0.961. **Calibration error:** ECE 0.037.
- **Seen kits:** recall 90.6%.
- **Speed:** 90 ms per raw page (median 129 KB).
- **Size:** 8.2 MB.

**Artifacts:** `models/html_detection/html-hybrid-2026.11.29/`. The `model.npz` and `trees.json.gz` are git-ignored;
`metadata.json` holds the checksums for both.

## D. Model comparison

| Task | Best candidate per view (validation) | Chosen |
|---|---|---|
| Email | Text TF-IDF models 0.991–0.996 PR-AUC; DistilBERT 0.994; engineered-feature trees 0.978–0.981 | Linear SVM: best PR-AUC, joint-best recall at 1% FPR, fewest hard legitimate emails flagged among text models, 2.9 MB, explainable. DistilBERT generalised slightly better to Ling-Spam (0.8% against about 2%) but caught less and needs a 268 MB model |
| HTML | Text 0.892, structure 0.858, markup 0.801, DistilBERT 0.833, hybrids 0.932–0.936 | Hybrid with markup: catches 68.6% at 1% FPR, against 54% for text alone, and is confirmed on test (65.4% against 36.7% and 44.3%) |

## E. Integration

**Files created:**

| Area | Files |
|---|---|
| Email code | `src/email_detection/`: `parsing.py`, `features.py`, `text_vectors.py`, `inference.py`, `data/build.py`, and `training/{data,benchmark,diagnose,transformer,train,evaluate}.py` |
| HTML code | `src/html_detection/`: `dom.py`, `features.py`, `trees.py`, `inference.py`, `data/build.py`, and `training/{data,benchmark,transformer,train,evaluate,e2e_api}.py` |
| App | `backend/api/app/content_models.py` |
| Tests | `tests/email_detection/test_email_pipeline.py`, `tests/html_detection/test_html_pipeline.py`, `backend/api/tests/test_content_models.py`, `frontend/src/case/ContentModelPanels.test.tsx` |
| Reports | `reports/email_pipeline/*`, `reports/html_pipeline/*`, `reports/content_models/*`, including `e2e/` evidence and screenshots |
| Model metadata | `models/email_detection/.../metadata.json`, `models/html_detection/.../metadata.json` |

**Files modified:**

- `backend/api/app/models.py`: the `email` and `html` request fields; `EmailAnalysis` and `PageAnalysis`.
- `backend/api/app/main.py`: `analyze_case` and `_store_case`.
- `backend/api/app/risk.py`: shown-only `email_model` and `page_model` components.
- `frontend/src/{api.js, types.ts, pages/Home.tsx, case/AnalysisPanels.tsx, case/TextLinkTab.tsx, styles.css}`.
- `docs/API.md`, `docs/MODELS.md`, `.env.example`, `.gitignore`, `pyrightconfig.json`.
- `reports/url_pipeline/e2e/*`: re-run to confirm the URL model is intact. Same scores, new case IDs.

**API changes** (additive; old requests behave as before):

- `POST /api/cases/analyze` accepts `email` (up to 1 MB) and `html` (up to 2 MB).
- Text that starts with email headers is also read as an email.
- The response gains `email_analysis` and `page_analysis`.

**Inference workflow:**

1. An email is parsed statically. Its subject and body go through the existing scam-message checks, and its links
   through the link check.
2. The email model scores the masked text, and header facts are listed as indicators.
3. A page's HTML is read statically, with its address if given. The text and markup models plus the structural features
   feed the tree model.
4. Both readings are shown components with `counted: false`.
5. A Moderate or High reading holds the result above Low for review, and never raises its level.
6. The weights are checked by SHA-256 on load. A missing, tampered or turned-off model reads `unavailable`. Nothing is
   fetched or run.

**Tests executed:**

| Check | Result |
|---|---|
| `pytest backend/api/tests backend/text tests` | **786 passed**: 756 earlier plus 30 new |
| `ruff check backend src tests` | Clean |
| `pyright` (new run-time modules added) | 0 errors |
| `npm --prefix frontend run check` | **52 passed** (4 new) and build succeeded |
| `python -m src.html_detection.training.e2e_api` (email and HTML through the running API) | 6 of 6 passed: same scores as a fresh model load, shown not counted, flags hold above Low (`reports/content_models/e2e/`) |
| `python -m src.url_detection.training.e2e_api` | 8 of 8 passed: the URL model is unchanged and working |
| Dashboard on http://localhost:5184 | Email and website HTML panels render with no console errors (`e2e/dashboard_*_model_panel.jpg`) |
| Parity | Pure-Python TF-IDF equals scikit-learn (email margin difference ≤ 3.6e-5; unit test). Pure-Python trees equal LightGBM (unit test). The exported HTML model reproduces validation PR-AUC 0.93628 exactly |

One test expectation was changed after measuring. A tiny invented genuine page reads Moderate, so the test now checks
ranking and "never High" instead of "none". The behaviour is documented as a limit.

## F. Limitations

**Email:**

- **No recent, HTML or non-English legitimate mail.** Real modern newsletters and receipts will be flagged more than
  the test shows: 13% of legitimate HTML mail was flagged, though the test had only 23 such emails.
- **37% of spam reads High.**
- **All phishing comes from one person's inbox,** so it may miss regional phishing such as Indian bank and UPI scams.
- **False positives:** short office notes with links or "your account" wording.
- **False negatives:** delivery and shared-document notices.

**HTML:**

- **About a third of phishing from unseen kits is missed at High.**
- **Content-copying scams are missed.** Kleinanzeigen fakes are caught 0.4% of the time.
- **Another collection's pages are read much worse:** 18% false positives on `webs.json`, and 8.3% of genuine brand
  homepages read High.
- **Language gaps:** Spanish and French genuine pages are flagged more often, and German phishing is weak.
- **Small pages:** minimal genuine pages read Moderate.
- **Free-hosting bias.**
- **Only 8 of 77 PhreshPhish files were used.**

**Both:**

- Calibrated to their validation mixes (about 21% and 28% phishing), not to real base rates.
- Not measured on this app's own submissions. That is why they are shown and not scored.

**Remaining blockers:** none for what was built.

**Open decisions for you:**

- Where to keep the weights: they are git-ignored, as the rules require.
- Whether to download more PhreshPhish files.
- What to do with the private `.crdownload` file.

## G. Completion status

| Component | Status | Evidence |
|---|---|---|
| Dataset inspection and inventory | COMPLETED | `dataset_inventory.md` |
| Email parsing (EML, MBOX, MIME, HTML bodies, encoded headers) | COMPLETED | `test_email_pipeline.py` |
| Email data quality, labels, deduplication, grouping, time split | COMPLETED | `email_pipeline/build_results.json`, `label_taxonomy.md` |
| Email experiments, training, calibration, lines | COMPLETED | `baseline_results.json`, `transformer_results.json`, `training_metrics.json` |
| Email independent evaluation and error analysis | COMPLETED | `evaluation_results.json`, `confusion_matrix.png`, `EMAIL_MODEL_REPORT.md` |
| HTML data (PhreshPhish) | PARTIALLY COMPLETED | 8 of 77 files used, by the approved download size; the build handles the rest unchanged |
| HTML static parsing, features, deduplication, grouping, time split | COMPLETED | `html_pipeline/build_results.json`, `test_html_pipeline.py` |
| HTML experiments, training, calibration, lines | COMPLETED | `baseline_results.json`, `training_metrics.json` |
| HTML independent evaluation and error analysis | COMPLETED | `evaluation_results.json`, `confusion_matrix.png`, `HTML_MODEL_REPORT.md` |
| Phishpedia encrypted archive | BLOCKED | Password-protected by its publishers; not opened |
| Fraudulent Email Corpus | BLOCKED | Folder is empty |
| API integration (additive, shown not scored) | COMPLETED | `test_content_models.py`, `e2e/summary.json` |
| Dashboard integration | COMPLETED | `ContentModelPanels.test.tsx`, screenshots |
| Existing URL model intact | COMPLETED | URL end-to-end 8/8; 786 tests pass |
| Scoring the new models into the unified risk | NOT STARTED, by design | Needs measurement on the app's own submissions first |
| Commit and push | COMPLETED | Pushed to `main` on 29 Nov 2026 |
| Weights on other devices | COMPLETED | URL (`url-charlr-2026.11.28`), website HTML (`html-hybrid-2026.11.29`) and name-free email (`email-tfidf-svm-private-2026.11.29`) on GitHub Releases, checksums verified after upload, fetched by `python -m src.download_models`. The original email weights stay unreleased (Enron names); see `EMAIL_MODEL_REPORT.md`, "Released version: names removed" |
