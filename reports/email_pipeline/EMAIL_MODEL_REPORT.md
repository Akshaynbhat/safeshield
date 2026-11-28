# Email phishing model

**Model:** `email-tfidf-svm-2026.11.29`. Status: candidate. Built 29 November 2026.

All figures are measured, and each comes from a file in this folder. They are signals about this code on these public
corpora, not proof of how it does in a real inbox.

## Data

The sources are listed in `../content_models/dataset_inventory.md`, and the labels are defined in `label_taxonomy.md`.
The build is `src/email_detection/data/build.py` (`build_results.json`, `build_log.txt`).

| Step | Count |
|---|---:|
| Messages read | 26,811: Nazario 5,759, SpamAssassin 10,745, Enron sample 7,414, Ling-Spam 2,893 |
| Dropped | 61: 8 mail-folder housekeeping records, 53 with fewer than 3 words |
| Exact duplicates merged (same masked text) | 6,161 |
| One text with two labels | 0 |
| Near-duplicate pairs (SimHash candidates, confirmed by 5-word-shingle Jaccard ≥ 0.7) | 2,820, none across labels |
| Groups (near-duplicates, thread subject, sender) | 11,687 |

| Split | Phishing | Legitimate | Notes |
|---|---:|---:|---|
| Train | 3,460 | 5,727 (Enron 4,100, SpamAssassin 1,627) | Phishing 2004–2022 |
| Validation | 412 | 1,508 | Phishing 2023, plus 36 older pulled forward with a 2023 campaign |
| Test | 795 | 4,024 (Enron 2,056, SpamAssassin 1,968) | Phishing 2024–2025, plus 1 pulled forward |
| Spam set (evaluation only) | — | — | 1,788 SpamAssassin spam |
| Cross-corpus set (evaluation only) | — | 2,407 Ling-Spam | Plus 468 Ling-Spam spam |

**How it is split:**

- **Phishing is split by time.** Test is the newest phishing.
- **Legitimate mail is split by group hash, 70/15/15.** No recent legitimate corpus exists, so a time split wasn't
  possible.
- **No group spans two splits.** Phishing is grouped by content and by subject within a year, not by its forged sender.

## Shortcuts found and removed (`shortcut_diagnosis.json`)

The corpora differ in era and format, and a model can learn the corpus instead of the phishing. A first diagnostic
model's strongest words showed this. The following were fixed before any model was chosen:

| Shortcut | Fix |
|---|---|
| `utf-0`, `iso-0-jp`: undecoded MIME subjects, only in phishing | Headers are decoded (`parsing._text`) |
| `url urltoken`, `urltoken date`: SpamAssassin's RSS-to-email item lines | Header-style lines inside bodies are removed (`features.BODY_HEADER_LINE`) |
| `hou/ect`, `enron`, `monkey.org`, `jose`, list names | Masked (`features.SOURCE_TERMS`, `NOTES_ADDRESS`) |
| HTML body: 94% of phishing, 1.3% of legitimate mail | `html_body` is kept out of the model and shown as evidence only |
| Authentication results (41% of Nazario, 0% of the others) and Received chains | Kept out of the model and shown as evidence only |

**Remaining, and not fixable with this data:**

- Enron's business words (`gas`, `houston`, `energy`) lean legitimate.
- Non-English words (`de`, `en`) lean phishing, because no legitimate corpus is non-English.

## Candidates (validation, at 1% of legitimate mail flagged)

From `baseline_results.json` and `transformer_results.json`.

| Model | PR-AUC | ROC-AUC | Recall | F1 | Macro-F1 | Legitimate HTML flagged (n=16) | Hard ham flagged (n=28) |
|---|---:|---:|---:|---:|---:|---:|---:|
| TF-IDF word + char, logistic regression C 16 | 0.9947 | 0.9980 | 0.983 | 0.974 | 0.983 | 12.5% | 14.3% |
| **TF-IDF word + char, linear SVM C 0.5 (chosen)** | **0.9956** | **0.9984** | **0.983** | **0.974** | **0.983** | **6.3%** | **7.1%** |
| TF-IDF words only, logistic regression | 0.9915 | 0.9962 | 0.971 | 0.967 | 0.979 | 12.5% | 10.7% |
| Hybrid: TF-IDF plus 29 engineered features, logistic regression | 0.9909 | 0.9945 | 0.981 | 0.972 | 0.982 | 6.3% | 7.1% |
| LightGBM, 29 engineered features | 0.9810 | 0.9937 | 0.903 | 0.931 | 0.957 | 0% | 0% |
| Gradient boosting, engineered | 0.9792 | 0.9929 | 0.891 | 0.924 | 0.952 | 0% | 0% |
| Random forest, engineered | 0.9779 | 0.9926 | 0.898 | 0.928 | 0.955 | 0% | 0% |
| DistilBERT fine-tuned (GPU, 3 epochs, 256 tokens) | 0.9940 | 0.9980 | 0.968 | — | — | 6.3% | 10.7% |

**Why the linear SVM:**

- **Best validation ranking,** with joint-best recall at the same false-positive line.
- **Fewest hard legitimate emails flagged** among the text models.
- **Small and cheap:** 2.9 MB, against 268 MB for DistilBERT, and 2.4 ms per message in pure Python.
- **Explainable:** each word's weight is known.

DistilBERT generalised slightly better to the unseen Ling-Spam corpus (0.8% flagged, against about 2% for a closely
related logistic-regression copy of the chosen model). It caught less at the same line, though, and needs a GPU-sized
dependency, so it wasn't chosen.

The engineered-feature models flag no hard legitimate mail but miss about 10% more phishing.

## Training, calibration and lines (`training_metrics.json`, `models/email_detection/email-tfidf-svm-2026.11.29/metadata.json`)

- **Fitting:** on train. Vectorising took 16.7 s and fitting 1.4 s, on the CPU.
- **Calibration:** Platt scaling on half of validation, split by group. ECE on the other half fell from 0.239 (raw margin)
  to 0.014.
- **High line 0.1628:** at most 1% of validation legitimate mail reaches it.
- **Moderate line 0.0347:** at most 3% reaches it.
- The calibrated scores are low because the model is calibrated where about 21% of mail is phishing.

## Independent test (`evaluation_results.json`, `confusion_matrix.png`)

The test split was read once, at 2026-11-28 19:17:51 UTC (`test_access_log.jsonl`). Nothing was tuned after.

| | At High | At Moderate |
|---|---:|---:|
| Accuracy | 0.983 | 0.957 |
| Phishing precision / recall / F1 | 0.934 / 0.967 / 0.951 | 0.801 / 0.986 / 0.884 |
| Legitimate precision / recall / F1 | 0.994 / 0.987 / 0.990 | |
| Macro-F1 | 0.970 | 0.929 |
| False-positive rate | 1.34% | 4.85% |
| False-negative rate | 3.27% | 1.38% |

Confusion matrix at High: TP 769, FP 54, FN 26, TN 3,970.

- **Ranking:** PR-AUC 0.989, ROC-AUC 0.996.
- **Calibration error:** ECE 0.004.
- **2024–2025 phishing only:** the same results (768/794 caught).

| By year | Recall at High |
|---|---:|
| 2024 (355) | 95.5% |
| 2025 (439) | 97.7% |

### Legitimate mail flagged

| Set | n | High | Moderate or above |
|---|---:|---:|---:|
| Enron (test) | 2,056 | 1.8% | 6.2% |
| SpamAssassin ham (test) | 1,968 | 0.9% | 3.4% |
| With links | 1,789 | 1.6% | 5.8% |
| With urgent or account words | 896 | 1.2% | 5.5% |
| With payment words | 933 | 1.1% | 4.0% |
| HTML mail | 23 | 13.0% | 17.4% |
| SpamAssassin hard ham | 28 | 10.7% | 17.9% |
| Ling-Spam legitimate (unseen corpus) | 2,407 | 2.4% | 6.7% |

### Spam

| Set | Reads as phishing at High |
|---|---:|
| SpamAssassin spam (1,788) | 37.0% (64.4% Moderate or above) |
| Ling-Spam spam (468) | 12.8% |

### Runner-up candidates on the same test rows

This is a comparison only: the choice was made on validation before the test was read.

| Model | PR-AUC | Recall | FPR | F1 | Macro-F1 |
|---|---:|---:|---:|---:|---:|
| Chosen SVM | 0.989 | 0.967 | 1.34% | 0.951 | 0.970 |
| TF-IDF logistic regression | 0.988 | 0.966 | 1.37% | 0.949 | 0.970 |
| DistilBERT | 0.990 | 0.935 | 0.62% | 0.951 | 0.971 |
| LightGBM, engineered | 0.958 | 0.897 | 2.49% | 0.887 | 0.932 |

DistilBERT trades recall for fewer false alarms at about the same F1.

### Speed and size

| Measure | Value |
|---|---:|
| Score only | 2.4 ms per message |
| Parse, features and score of a raw email | 11.8 ms per message (pure Python, CPU) |
| Weights file | 2.9 MB |
| Peak Python memory while loading | 53 MB |
| Peak Python memory while scoring 200 messages | 14 MB |

## Errors

Error analysis is in counts and features, with no message text.

**False positives at High (54):** 37 are Enron and 17 SpamAssassin. Of those, 54% have links, 30% are under 200
characters, and 20% use account or urgent words. Terms pushing them up include `your`, links, `account`, `rewards`,
`view`, and `test` (system notices).

**False negatives below Moderate (11, all Nazario):** 7 are from 2024 and 4 from 2025. 91% are HTML with links, and the
median body is 2,419 characters. They read like delivery notices and shared-document notices.

## Limits

- **Legitimate mail is 1999–2003 office and list mail.** Modern newsletters, receipts and bank notices are almost absent,
  and only 23 legitimate HTML emails were in the test, 13% of them flagged. Expect more false alarms on real modern HTML
  mail.
- **Non-English legitimate mail is absent,** so a non-English email leans towards phishing.
- **The phishing comes from one person's inbox** (Nazario), so it may not cover phishing aimed at other countries,
  including Indian banks and UPI.
- **The model reads text.** Header facts such as authentication failures and reply-to mismatches are shown, not scored.
- **In the app it is shown, not scored,** until it is measured on the app's own submissions.

## Released version: names removed

`email-tfidf-svm-private-2026.11.29` is the version the app uses by default, and it is on GitHub Release
`email-tfidf-svm-private-2026.11.29`. It uses the same recipe, data, split and lines rule as the model described above,
with one change: people's names are kept out of its vocabulary (`src/email_detection/training/privacy.py`).

**How the names were found and removed** (`privacy_names.json`):

1. **Collect names.** Name tokens come from the person-naming headers (From, To, Cc, X-From, X-To, X-cc and others) of
   533,905 messages: every one of the 517,401 Enron messages, plus SpamAssassin and Nazario. Enron mailbox owners are
   added. That gives 118,776 tokens.
2. **Set aside ordinary words.** A token that appears in 20 or more documents of corpora without these people (Nazario
   phishing, Ling-Spam) counts as an ordinary word: 1,963 tokens, such as "may" and "white".
3. **Drop:**
   - word entries containing a remaining name token;
   - word pairs whose two words both appear in name headers (this catches "chris germany");
   - character n-grams found only inside names.

   That removed 61,609 of 169,429 word entries and 7,594 of 164,872 character n-grams.
4. **Check.**
   - No remaining entry contains a name token or a two-name pair.
   - None contains a surname of an Enron mailbox owner, except surnames that are ordinary words (e.g. "smith", "white")
     and appear only beside an ordinary word.
   - None of the well-known Enron names remains.
   - The app's pure-Python scorer still matches scikit-learn (largest margin difference 0.00025).

The name list stays in `data/processed/email/`, which is git-ignored. It is never shipped.

| | Original | Name-free |
|---|---:|---:|
| Validation PR-AUC | 0.9956 | 0.9951 |
| Validation recall at 1% FPR | 98.3% | 97.8% |
| Test at High: recall | 96.7% | 96.4% |
| Test at High: precision | 93.4% | 93.6% |
| Test at High: FPR | 1.34% | 1.29% |
| Test: PR-AUC | 0.989 | 0.988 |
| Test: F1 | 0.951 | 0.950 |
| Test: macro-F1 | 0.970 | 0.970 |
| Ling-Spam legitimate flagged at High | 2.4% | 2.2% |
| SpamAssassin spam flagged at High | 37.0% | 34.2% |
| Weights | 2.9 MB | 2.2 MB |

**About the test read.** The name-free version was evaluated on the test split once, at 2026-11-28 21:04:19 UTC (the
second entry in `test_access_log.jsonl`). It was a new model needing its own figures. Nothing was chosen from that read:
the decision to release rested on privacy, made before it ran. The original model's results are unchanged.

The results are in `evaluation_results_private.json`, `confusion_matrix_private.png`, `training_metrics_private.json`
and `train_private_log.txt`.

## Why the original weights weren't released

The original `email-tfidf-svm-2026.11.29` weights weren't published, for two reasons found on 29 November 2026:

- **Privacy.** The model keeps its vocabulary: 169,429 word and word-pair entries and 164,872 character n-grams. 1,571
  word entries contain the surname of one of the 133 Enron mailbox owners, and some are full-name fragments. The Enron
  corpus is public, but its maintainer asks users to "be sensitive to the privacy of the people involved".
- **Licence.** SpamAssassin's corpus is offered to spam-filter developers. Its readme states "Copyright for the text in
  the messages remains with the original senders", and it grants no licence. Nazario's corpus is CC BY 4.0.

The name-free version above deals with the first reason. For the second, the release holds weights and n-grams only,
never messages, and credits each source.

## Reproduce

```
.venv312\Scripts\python -m src.email_detection.data.build
.venv312\Scripts\python -m src.email_detection.training.benchmark
.venv312\Scripts\python -m src.email_detection.training.transformer
.venv312\Scripts\python -m src.email_detection.training.train
.venv312\Scripts\python -m src.email_detection.training.evaluate
.venv312\Scripts\python -m src.email_detection.training.privacy
.venv312\Scripts\python -m src.email_detection.training.train --private
.venv312\Scripts\python -m src.email_detection.training.evaluate --version email-tfidf-svm-private-2026.11.29 --tag _private --no-candidates
```
