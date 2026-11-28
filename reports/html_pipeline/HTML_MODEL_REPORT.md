# Website HTML phishing model

**Model:** `html-hybrid-2026.11.29`. Status: candidate. Built 29 November 2026.

All figures are measured, and each comes from a file in this folder. They are signals, not proof of how the model does
on the pages a person actually visits.

## Data

The sources are listed in `../content_models/dataset_inventory.md`. The build is `src/html_detection/data/build.py`
(`build_results.json`, `build_log.txt`). Every page is read as text by `src/html_detection/dom.py`: nothing is fetched,
rendered or run.

| Step | Count |
|---|---:|
| PhreshPhish pages read (8 of 77 files) | 71,846 |
| Exact duplicate HTML merged | 5,431 |
| Empty pages (no text, no inputs) dropped | 1,857 |
| The same HTML under both labels, excluded | 2 |
| After deduplication | 64,556 |
| Groups (registered domain plus near-duplicate pages, Jaccard ≥ 0.8) | 28,302 |
| Near-duplicate pairs | 194,953. Of these, 196 pair a genuine page with a phishing copy; they are kept apart, not joined |

| Split | Genuine | Phishing | Dates | Rule |
|---|---:|---:|---|---|
| Train | 20,320 | 15,700 | Jul 2024 – Sep 2025 | Groups first seen before 1 Jun 2025 |
| Validation | 4,887 | 1,950 | Jun – Sep 2025 | Groups first seen from 1 Jun 2025: new domains and kits |
| Test, unseen (headline) | 7,482 | 4,195 | Sep – Dec 2025 | PhreshPhish's later test files, domain and kit never seen |
| Test, seen group | 6,267 | 3,755 | Sep – Dec 2025 | Reported apart: same domain or kit as a training page |

- **Address hidden:** 15% of pages, by hash, are featurised as if their address were unknown, so the model works with or
  without one.
- **Biggest groups:** free-hosting phishing (`pages.dev`, `sites.google.com`, `github.io`: 8,172 pages), and
  `gitbook.io` and `webflow.io` kits (3,709). Each group stays inside one split.

## What the model reads (`src/html_detection/features.py`)

| Part | Contents |
|---|---|
| 54 structural features | Forms and where they post (another domain, `.php`, `mailto:`), password, email and card inputs, hidden inputs, links (external, dead or `#`, display text against destination), iframes, external scripts, stylesheets, images and favicon, inline script size, script redirects, obfuscation (`eval`, `atob`, `unescape`) and key listeners, meta refresh, hidden elements, a brand in the title that isn't in the host, a brand in the host, free-hosting platform, IP host, DOM depth and size, privacy or terms links, copyright, `data:` images, `<base>` |
| Page text | Title, description, form field names and visible text, with addresses and numbers masked |
| Markup tokens | Class, id and input names, script and form-target file names, the site generator |

## Candidates (validation: new domains and kits, at 1% of genuine pages flagged)

From `baseline_results.json` and `transformer_results.json`.

| Model | PR-AUC | ROC-AUC | Recall | F1 | Macro-F1 | Genuine pages with a password field flagged |
|---|---:|---:|---:|---:|---:|---:|
| Text TF-IDF, logistic regression C 8 | 0.886 | 0.940 | 0.534 | 0.685 | 0.798 | 2.2% |
| Text TF-IDF, linear SVM | 0.892 | 0.943 | 0.544 | 0.693 | 0.802 | 2.3% |
| LightGBM, structural | 0.858 | 0.918 | 0.501 | 0.657 | 0.781 | 1.4% |
| Random forest, structural | 0.826 | 0.897 | 0.479 | 0.638 | 0.769 | 1.5% |
| Gradient boosting, structural | 0.846 | 0.911 | 0.454 | 0.614 | 0.756 | 1.5% |
| Markup tokens, logistic regression | 0.801 | 0.871 | 0.452 | 0.612 | 0.754 | 2.2% |
| DistilBERT on page text (GPU, 2 epochs) | 0.833 | 0.904 | 0.352 | — | — | 2.2% |
| Hybrid: LightGBM on structure plus text score | 0.932 | 0.962 | 0.652 | 0.778 | 0.854 | 1.8% |
| **Hybrid: structure, text and markup, 31 leaves (chosen)** | **0.936** | **0.964** | **0.686** | **0.802** | **0.869** | **1.5%** |

**Why the hybrid:**

- **The views combine well.** Text alone and structure alone each catch about half the phishing, and together they catch
  more than either.
- **It's honestly stacked.** The text and markup scores it learns from are out-of-fold, from 5 folds split by group, so
  the booster never trusts a text model that saw the same domain or kit.
- **It's light.** It runs in pure Python with no LightGBM: the trees are exported to JSON (`trees.py`, with a parity
  test).

DistilBERT read page text worse than TF-IDF and was dropped.

XGBoost isn't installed. LightGBM represents gradient boosting, so it wasn't added.

## Training, calibration and lines (`training_metrics.json`, `models/html_detection/html-hybrid-2026.11.29/metadata.json`)

- **Structure:** text model C 8, markup model C 4, LightGBM with 31 leaves and 600 trees, all on train, on the CPU (380 s in all).
- **Most important inputs** (by gain): the text score, then the markup score, dead links, page size, free hosting,
  hidden elements and images.
- **Calibration:** Platt scaling on half of validation, split by group. ECE on the other half fell from 0.046 to 0.031.
- **High line 0.7828:** at most 1% of validation genuine pages reach it.
- **Moderate line 0.5834:** at most 3% reach it.
- **The exported pure-Python model matches training exactly:** validation PR-AUC 0.93628 both ways.

## Independent test (`evaluation_results.json`, `confusion_matrix.png`)

The test files were read once, at 2026-11-28 20:20:18 UTC (`test_access_log.jsonl`).

### Unseen pages: 11,677 (4,195 phishing)

| | At High | At Moderate |
|---|---:|---:|
| Accuracy | 0.868 | |
| Phishing precision / recall / F1 | 0.968 / 0.654 / 0.780 | recall 0.738 |
| Genuine precision / recall / F1 | 0.836 / 0.988 / 0.905 | |
| Macro-F1 | 0.843 | |
| False-positive rate | 1.22% | 3.05% |
| False-negative rate | 34.6% | 26.3% |

Confusion matrix at High: TP 2,742, FP 91, FN 1,453, TN 7,391.

- **Ranking:** PR-AUC 0.942, ROC-AUC 0.961.
- **Calibration error:** ECE 0.037.

### Comparisons

| Compared with | Result at High |
|---|---|
| Seen group (10,022 pages) | Recall 90.6%, FPR 0.42%, PR-AUC 0.993. Known kits are easy, and that is why they are kept out of the headline |
| Address known (9,904) | Recall 65.1%, FPR 1.14% |
| Address hidden (1,773) | Recall 66.7%, FPR 1.67% |
| Single-view candidates on the same unseen rows (lines from validation) | Text only: recall 36.7% at 0.98% FPR. Structure only: recall 44.3% at 0.84% FPR. Hybrid: 65.4% at 1.22% |

| Month (unseen) | Recall at High | FPR at High |
|---|---:|---:|
| Sep 2025 | 54.6% | 0.98% |
| Oct 2025 | 66.9% | 1.08% |
| Nov 2025 | 65.4% | 2.01% |
| Dec 2025 (102 pages, no phishing) | — | 11.8% |

| Language | Recall at High | FPR at High |
|---|---:|---:|
| English | 68.1% | 0.89% |
| Japanese | 55.2% | 0.24% |
| French | 86.5% | 6.7% |
| German | 21.4% | 2.6% |
| Italian | 39.0% | 1.1% |
| Spanish (171 pages) | 87.4% | 22.7% |

**By the brand impersonated (recall at High):** betwinner 90.9%, robinhood 83.3%, naver 83.1%, microsoft 74.6%,
google 51.4%, amazon 39.0%, rakuten 20.9%, **kleinanzeigen 0.4% (261 pages)**.

### Hard cases (unseen)

| Set | n | High | Moderate or above |
|---|---:|---:|---:|
| Genuine with a password field | 1,016 | 2.1% | 4.0% |
| Genuine with login words | 4,035 | 0.6% | 1.8% |
| Genuine with a brand in the title | 637 | 1.1% | 3.6% |
| Genuine, address hidden | 1,139 | 1.7% | 3.8% |
| Phishing without a password field | 3,636 | 66.2% caught | 75.0% |
| Phishing, non-English | 1,555 | 60.6% caught | 69.8% |

### Other datasets (never trained on)

| Set | Result |
|---|---|
| ealvaradob `webs.json` (15,756, older and truncated pages, no addresses) | PR-AUC 0.818. At the High line: recall 85.9%, **FPR 18.1%** |
| Phishpedia brand homepages (181 genuine) | 8.3% read High |
| Phish discovery database pages (20 phishing) | 45% read High |

### Speed and size

| Measure | Value |
|---|---:|
| From stored features | 6.4 ms per page |
| Whole path from raw HTML (median page 129 KB): static read, features, three models | 90 ms per page, pure Python, CPU |
| Weights | 7.0 MB plus 1.2 MB of trees |
| Peak Python memory while loading | 114 MB |
| Peak Python memory while scoring 200 pages | 3.8 MB |

## Errors (unseen; counts and features only)

**False positives at High (91):**

- 64% are English, then Spanish (10) and French (6).
- 23% have a password field and 53% any form.
- 21% have under 200 characters of text.
- Many are real banks and crypto services: `capitecbank.co.za`, `santander.com.ar`, `promerica.fi.cr`, `uniswap.org`.

**False negatives below Moderate (1,101):**

- 70% have a form but only 17% a password field.
- The largest group is German **kleinanzeigen** classified-ad scams (260): fake marketplace and payment pages with
  ordinary-looking content.
- Then `punktum_dk` (46), rakuten (40), and generic webmail phishing (34).

## Limits

- **New kits are the hard case.** About a third of phishing from unseen kits is missed at High.
- **Pages that copy the genuine site's text and layout look genuine to this model.** Classified-ad and marketplace scams
  are the clearest case. The URL model and threat lists must carry those.
- **Free hosting is a strong feature.** Almost no genuine PhreshPhish page is free-hosted (1 in validation), so genuine
  sites on such platforms may read high.
- **Small, minimal genuine pages read Moderate** (see the unit test's toy page). Real pages are far larger.
- **Another collection's pages (`webs.json`) are read much worse,** with 18% false positives. Expect the same on pages
  saved or truncated differently from PhreshPhish's.
- **Spanish and French genuine pages** are flagged more often than English ones.
- **Only 8 of PhreshPhish's 77 files were used.** More data would likely help most on new kits and languages.
- **In the app it is shown, not scored,** until it is measured on the app's own submissions.

## Reproduce

```
.venv312\Scripts\python -m src.html_detection.data.build --workers 8
.venv312\Scripts\python -m src.html_detection.training.benchmark
.venv312\Scripts\python -m src.html_detection.training.transformer
.venv312\Scripts\python -m src.html_detection.training.train --leaves 31 --trees 600
.venv312\Scripts\python -m src.html_detection.training.evaluate
```
