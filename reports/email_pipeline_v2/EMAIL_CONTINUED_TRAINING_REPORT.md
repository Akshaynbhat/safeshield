# Email model: continued training on the second dataset batch

Date: 29–30 November 2026. Scope: the email phishing model only. The URL, website HTML and message pipelines weren't
touched, and no app code changed.

**Outcome.** A continued model, `email-tfidf-svm-private-2026.11.30`, was trained from the deployed checkpoint on the new,
unique mail only, and saved separately. The deployed model is unchanged.

The new model isn't made the default, for two reasons (§10):

- **Mixed results.** It raises far fewer false alarms everywhere, but it catches 6 points less of the first build's
  test phishing at the High line.
- **Licence.** Its phishing data comes from Phishing Pot, which is licensed for non-commercial use only.

It can be switched on, with no code change, by setting `EMAIL_CLASSIFIER_VERSION=email-tfidf-svm-private-2026.11.30`.

**The finding that matters most.** The new batch contains **no modern legitimate mail**. Every legitimate message that
survived checking is mailing-list mail from 2002–2008. So the false alarms on today's genuine receipts, deliveries and
account notices can't be fixed with this data. An invented genuine shipping notice is still flagged High by both models.

## Deliverables

| # | Deliverable | Where |
|---|---|---|
| 1 | Existing email model audit | §1 |
| 2 | Previous training dataset inventory | §2 and `DATASET_AUDIT_AND_COMPARISON_REPORT.md` |
| 3 | New dataset inventory | §3 |
| 4 | Extraction report | §4; `build_results.json`, `build_log.txt` |
| 5 | Duplicate report | §5; per record in `data/processed/email_new/manifest.csv` |
| 6 | Label-mapping report | §6 |
| 7 | Cleaned, deduplicated dataset | `data/processed/email_new/records.parquet` (git-ignored: holds mail text) |
| 8 | Class distribution | §7 |
| 9 | Training configuration | §8; the new model's `metadata.json` → `training` |
| 10 | Training logs | `train_log.txt`, `training_metrics.json` |
| 11 | New checkpoint | `models/email_detection/email-tfidf-svm-private-2026.11.30/` |
| 12 | Old-versus-new evaluation | §9; `comparison.json`, `confusion_old.png`, `confusion_new.png` |
| 13 | False-positive and false-negative analysis | §9.3 |
| 14 | Calibration and thresholds | §8.3 |
| 15 | Integration and compatibility tests | §10 |
| 16 | Summary of changes | §11 |

Files without a path prefix are in `reports/email_pipeline_v2/`. Code: `src/email_detection/data/build_new.py`,
`src/email_detection/training/continue_train.py` and `src/email_detection/training/compare.py`.

---

## 1. The existing email model (inspected before any change)

| Item | Finding |
|---|---|
| Deployed version | `email-tfidf-svm-private-2026.11.29`, set by `DEFAULT_VERSION` in `src/email_detection/inference.py` and overridable with `EMAIL_CLASSIFIER_VERSION` |
| Architecture | Word 1–2-gram and character 3–5-gram TF-IDF, linear SVM (squared hinge, C 0.5, balanced classes), Platt calibration. Not a neural network, so it has no tokenizer: its "tokenizer" is the saved vocabulary plus `src/email_detection/text_vectors.py` |
| Vocabulary | 107,820 word and 157,278 character entries, with people's names filtered out (`training/privacy.py`) |
| Artifacts | `model.npz` (vocabulary, IDF, coefficients, intercept) and `metadata.json`. Weights are checked by SHA-256 on load |
| Labels | Phishing = 1, legitimate = 0. Spam is never a training class |
| Thresholds | High 0.1913 and Moderate 0.0469, set so at most 1% and 3% of validation legitimate mail reach them |
| App integration | `backend/api/app/content_models.py` calls `src.email_detection.inference.classify`. The reading is shown but never counted in the unified risk |
| Previous training | `src/email_detection/training/train.py`, on `data/processed/email/messages.parquet` |

## 2. What the first model was trained on (VERIFIED in the dataset audit)

| Split | Nazario (phishing) | Enron sample (legitimate) | SpamAssassin ham (legitimate) | Total |
|---|---:|---:|---:|---:|
| Train | 3,460 | 4,100 | 1,627 | 9,187 |
| Validation | 412 | 979 | 529 | 1,920 |
| Test | 795 | 2,056 | 1,968 | 4,819 |

SpamAssassin spam (1,788) and Ling-Spam (2,875) are evaluation only. All 20,589 first-build messages, with their text
hashes and splits, are in `messages.parquet`. Duplicate checks against the old corpus were therefore possible and
precise.

## 3. New dataset inventory

Each folder was inspected file by file. There are no Git LFS pointer files and no encrypted archives.

| Folder | What is actually there | Usable records | Licence |
|---|---|---:|---|
| `Phishing_Pot/` | 12,864 `.eml` files, full headers, honeypot mail (2019–2026) | 12,862 parsed; 2 not parseable | **CC BY-NC 4.0, non-commercial only** |
| `Phishing_Pot/email/oroginal3989.csv` | Not email: a list of people's names, addresses and phone numbers | **Excluded, never read further** | n/a |
| `phishing_pot-main.zip` (1.06 GB) | Archive copy of the folder | Not read again | n/a |
| `CW-L_Email_Corpus/` | 1,501 `.eml` files: routing headers stripped, URLs defanged, recipients redacted. "Spam, scam or phishing", unsorted | 1,501 | MIT |
| `message-corpus-main.zip` | Archive copy of CW-L | Not read again | n/a |
| `PhishMMF/` | 6 zipped JSONL files: CEAS 2008 ham (3,000), SpamAssassin ham (3,000), Phishing Pot (3,000), Datacon 2023 (2 × 1,500); plus `all.zip` and `*.npy`, which are LLM-extracted features, not mail | 12,000 | MIT (repackaged sources keep their own terms) |
| `PhishMMF-main.zip` | Archive copy of the folder | Not read again | n/a |
| `Dror_Rabin/` | Hugging Face cache plus 2 Parquet files: 30,651 prompt-formatted rows. Its text is CEAS 2008 (`ceas-challenge.cc` receivers) | 30,651 | Not stated (from a Kaggle set) |
| `IBM/` | Hugging Face cache plus 2 Parquet files: 16,672 rows of lower-cased, space-split text (Enron-Spam style) | 16,672 | Not stated |
| `E-PhishLLM/` | `ephishLLM.json`: 16,616 LLM-generated mails (English 11,502; Italian, German and others) | 16,616 | CC BY 4.0 |
| `SpaPhish/` (folder) | **Empty** | 0 | n/a |
| `SpaPhish … .zip` | CSV of 1,395 Spanish mails, with persuasion annotations | 1,395 | See its README |

## 4. Extraction

**How records were read.**
- `.eml` files went through the app's own parser, `src/email_detection/parsing.py`.
- Flat records (subject, sender, date, body) were rebuilt as plain-text messages and went through the same parser,
  so every record reaches the same masking (`features.model_text`).
- No HTML, script, attachment or link was executed or opened.
- Archives were read in memory, never extracted to disk.

**Rejected as unreadable or too short** (fewer than 5 words, the app's minimum): 883 records. Most were 716 Datacon
messages left with no text, 60 Dror Rabin rows and 59 IBM rows.

**Problems found during extraction, and what was done:**

| Problem | Handling |
|---|---|
| Phishing Pot's anonymisation put `phishing@pot` and the word "phishing" (as the recipient's name) into almost every message, which tells a model the label | The words "phishing" and "pot" are removed from that source's text before anything else |
| CW-L uses "redacted" for its recipients in the same way | Removed |
| Dror Rabin rows are wrapped in an LLM prompt ("Is the following email safe or phishing??", "Email type is: …") | The prompt is stripped, and sender, date, subject and body are split out |
| PhishMMF's phishing files store the body as a printed Python dict | Read as literals only (`ast.literal_eval`, which executes nothing) |

## 5. Duplicates

Checks ran in this order; the first match decides the record's status. A copy is kept from the highest-priority source:
`.eml` sources before flattened copies, and real mail before generated mail.

1. **Same file bytes** (SHA-256).
2. **Same masked model text** (SHA-256).
3. **Same text once punctuation, digits and spacing are dropped.** Checked on the whole message, then on the body alone,
   which catches "Re:" and "Fwd:" subject variants.
4. **Against the first build:** exact and normalised matches against all 20,589 first-build messages, including its
   test split.
5. **Near-duplicates:** 64-bit SimHash candidates confirmed on 5-word shingles (Jaccard ≥ 0.7), the same rule as the
   first build. This catches template variants without merging mail that only shares boilerplate. It was run across
   the new batch and the first build together: 11,161 pairs. A group that reaches a first-build message is dropped
   whole; otherwise one message is kept per group.
6. **Opposite labels:** a duplicate set whose members carry opposite labels is set aside whole (27 records).

| Dataset | Read | Same file | Exact | Normalised | Normalised body | In first build | Near-dup of first build | Near-dup in batch | Rejected | **Unique** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Phishing Pot | 12,862 | 7 | 2,561 | 131 | 1,892 | 0 | 0 | 389 | 30 | **7,852** |
| CW-L | 1,501 | 0 | 196 | 3 | 103 | 0 | 0 | 454 | 3 | **742** |
| PhishMMF CEAS 2008 | 3,000 | 0 | 15 | 0 | 10 | 0 | 0 | 74 | 0 | **2,901** |
| PhishMMF SpamAssassin | 3,000 | 0 | 17 | 0 | 32 | **2,398** | **235** | 0 | 4 | **314** |
| PhishMMF Phishing Pot | 3,000 | 23 | 1,730 | 569 | 76 | 0 | 0 | 268 | 8 | **326** |
| PhishMMF Datacon 2023 | 3,000 | 150 | 1,248 | 340 | 21 | 0 | 0 | 62 | 716 | **463** |
| IBM | 16,672 | 0 | 956 | 78 | 0 | 294 | 0 | 715 | 59 | **14,570** |
| Dror Rabin | 30,651 | 7 | 3,138 | 657 | 2,723 | 0 | 0 | 821 | 60 | **23,245** |
| E-PhishLLM | 16,616 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | **16,615** |
| SpaPhish | 1,395 | 0 | 43 | 17 | 23 | 0 | 0 | 109 | 3 | **1,200** |

**What this shows:**
- PhishMMF's SpamAssassin file is almost entirely the first build's SpamAssassin ham: 2,633 of 3,000.
- PhishMMF's Phishing Pot file is almost entirely Phishing Pot itself: 2,674 of 3,000 duplicates.
- Dror Rabin's training half was padded with repeats: 6,525 exact or normalised duplicates. That's how it reaches an
  exact 13,473 / 13,473 balance.
- None of the real phishing duplicates the first build, so the new phishing is genuinely new.

Every row's status, the record it duplicates, and the reason are in `manifest.csv`.

## 6. Label mapping

The email model has two classes, phishing and legitimate. A source label is mapped only when its definition matches.

| Source label | Mapped to | Why |
|---|---|---|
| Phishing Pot (honeypot) | Phishing, **only when the message asks for something**: a login, account details, a payment or transfer, or money to claim | Honeypots also catch marketing; 1,093 English Phishing Pot messages ask for nothing and are set aside |
| PhishMMF CEAS 2008 ham and SpamAssassin ham | Legitimate | Curated ham |
| Dror Rabin "safe email" | Legitimate | CEAS 2008 ham |
| Dror Rabin "phishing email" | **Set aside (8,309)** | It is CEAS 2008 spam (pill and dating adverts) |
| IBM "Normal" / "Phishing" | **Set aside whole (14,570)** | "Phishing" is Enron-Spam advertising ("software", "offer", "save"). "Normal" is Enron mail the first build already samples. Its tokenised style ("e . g .") is a shortcut only this source has |
| Datacon 2023 | **Set aside (463)** | Mostly Chinese; the English part is journal and conference adverts |
| CW-L "unsolicited" | **Evaluation only (736)** | Its authors leave spam, scam and phishing unsorted. It isn't legitimate either |
| E-PhishLLM | **Kept apart as synthetic (8,976 English)** | Generated mail is never mixed into training here. It serves as the only modern-style legitimate set for measuring false alarms |
| Anything not in English | **Set aside** | The model reads English words. This covers 4,811 Phishing Pot messages (German, Portuguese, Spanish, casino spam), all of SpaPhish (1,200), and E-PhishLLM's Italian, German and others |
| Phishing-labelled advertising | **Set aside** | Pill, casino and replica adverts: 177 in Phishing Pot |

Language is identified by a share of common English function words, plus a check for non-Latin scripts. It's a
heuristic: on Phishing Pot, the most common words among the mail it marked "not English" were German, Portuguese and
Spanish function words, which supports it.

## 7. Class distribution after cleaning

| Split | Phishing (all Phishing Pot) | Legitimate | Legitimate by source |
|---|---:|---:|---|
| Train | 1,231 | 16,059 | Dror (CEAS 2008) 13,294; CEAS 2008 2,535; SpamAssassin 230 |
| Validation | 329 | 829 | |
| Test | 328 | 987 | |

**How the split works.** Groups were built from:
- near-duplicate groups;
- the same thread subject;
- the same sender;
- for phishing, the same sender domain, unless it's a free-mail provider (gmail and the like).

The split is 70/15/15 by group, so no campaign or thread crosses splits.

**Balancing.** No oversampling and no synthetic additions. Class imbalance (7% phishing) is handled by balanced class
weights in the loss, as in the first model.

**The confound.**

| Class | Years | HTML bodies |
|---|---|---|
| Phishing | 2022–2026 | 85% |
| Legitimate | 2002–2008 | 0% (flattened sources) |

This is the same source-and-era confound the dataset audit found, and it limits what this data can teach (§9).

## 8. Training

### 8.1 Why "continued" means this here

A linear SVM has no optimiser state to resume. Continuing from the checkpoint therefore means:

- the saved vocabulary and IDF are kept exactly, so the app reads text as before and the names filter still holds;
- the weights start from the saved ones and are trained further, on the new train split only, with the same loss
  (squared hinge, balanced classes) by mini-batch gradient descent;
- a pull back towards the saved weights, `(anchor/2)·‖w − w_saved‖²`, limits forgetting.

The first build's training mail is never fed back in. The cost of this approach: words outside the saved vocabulary
can't be learned.

**Parity check.** Before training, the batch vectors times the saved weights were checked against the app's own
margins on 200 messages. The largest gap was below 1e-3; a larger one stops the run.

### 8.2 Configuration (`metadata.json` → `training`; `training_metrics.json`)

| Setting | Value |
|---|---|
| Starting weights | `email-tfidf-svm-private-2026.11.29` (SHA-256 recorded) |
| Grid | Anchor in {1e-2, 1e-3, 1e-4} × learning rate in {0.05, 0.2}, 8 epochs each, rate falling as lr/√epoch, batch 256, seed 20261130 |
| Chosen | Anchor 1e-4, learning rate 0.2, epoch 8 |
| Selection rule | Recall at 1% false positives on both validation splits, as long as first-build validation recall stays within 2 points of the saved model's (97.6% against 97.8%) |
| Validation recall at 1% FPR | New split: 47.1% → 79.6%. Both splits: 80.4% → 89.7% |
| Not used | Weight decay beyond the anchor, warm-up, gradient accumulation and mixed precision: none apply to a linear model on sparse features |
| Time | Seconds on CPU |

### 8.3 Calibration and thresholds

- **Calibration:** Platt scaling refitted on one half of both validation splits, split by group.
- **Thresholds:** High 0.5786 and Moderate 0.2122, at 1% and 3% of validation legitimate mail, the first model's rule.
- **No test set was used** for either.

The new lines are stricter than the old ones because the new validation set's legitimate mail (CEAS 2008) is harder.
That strictness explains much of the false-alarm reduction below.

## 9. Old versus new, on identical sets

Two readings of the old model are shown:

- **as deployed:** its own calibration and thresholds;
- **re-lined:** the old weights with thresholds reset on the same validation as the new model. This separates what
  the new *weights* changed from what the new *thresholds* changed.

**The old test split's two reads.** The first build's test split was read twice (`reports/email_pipeline/test_access_log.jsonl`,
02:32 and 02:33 UTC): the first run stopped at a chart-drawing error after the read, and was rerun unchanged. Nothing
was tuned on it.

### 9.1 At the High line

| Set | Model | ROC-AUC | PR-AUC | Precision | Recall | F1 | FPR | TP / FP / FN / TN |
|---|---|---:|---:|---:|---:|---:|---:|---|
| **New batch test** (328 phishing, 987 legitimate) | Old, as deployed | 0.965 | 0.902 | 0.789 | 0.890 | 0.837 | 7.90% | 292 / 78 / 36 / 909 |
| | Old, re-lined | 0.965 | 0.902 | 0.900 | 0.656 | 0.758 | 2.43% | 215 / 24 / 113 / 963 |
| | **New** | **0.992** | **0.977** | **0.921** | **0.890** | **0.905** | **2.53%** | 292 / 25 / 36 / 962 |
| **First build test** (795 / 4,024) | Old, as deployed | 0.995 | 0.988 | 0.936 | **0.964** | 0.950 | 1.29% | 766 / 52 / 29 / 3,972 |
| | Old, re-lined | 0.995 | 0.988 | 0.988 | 0.903 | 0.944 | 0.22% | 718 / 9 / 77 / 4,015 |
| | **New** | **0.997** | **0.989** | 0.984 | 0.901 | 0.940 | 0.30% | 716 / 12 / 79 / 4,012 |
| **E-PhishLLM generated** (3,470 / 5,506; never trained on) | Old, as deployed | **0.965** | **0.964** | 0.854 | **0.915** | 0.884 | 9.84% | 3,176 / 542 / 294 / 4,964 |
| | Old, re-lined | 0.965 | 0.964 | 0.985 | 0.806 | 0.887 | 0.80% | 2,798 / 44 / 672 / 5,462 |
| | **New** | 0.956 | 0.957 | 0.922 | 0.872 | 0.896 | 4.65% | 3,025 / 256 / 445 / 5,250 |
| First build validation (used for choices, so not independent) | Old, as deployed | 0.998 | 0.995 | 0.962 | 0.978 | 0.970 | 1.06% | |
| | **New** | 0.999 | 0.996 | 0.992 | 0.939 | 0.965 | 0.20% | |

Accuracy, per-class figures and the Moderate line for every set are in `comparison.json`.

**At the Moderate line:**

| Set | Old, as deployed | New |
|---|---|---|
| First build test | 98.5% recall, 4.10% FPR | 94.3% recall, 0.94% FPR |
| New batch test | 95.7% recall, 18.1% FPR | 96.0% recall, 4.5% FPR |

### 9.2 Unlabelled and hard sets: share flagged High

| Set | Old, as deployed | New |
|---|---:|---:|
| SpamAssassin spam (should not read as phishing) | 34.2% | 21.0% |
| Ling-Spam (cross-corpus) | 3.6% | 1.6% |
| CW-L unwanted (spam, scams and phishing mixed) | 27.9% | 55.4% |

**Genuine look-alike mail flagged High** (legitimate mail matching each kind of wording):

| Kind | First build test: old → new | New batch test: old → new | E-PhishLLM: old → new |
|---|---|---|---|
| Account or security notice | 3.2% → 2.4% | 0% → 0% | 17.9% → 12.8% |
| Receipt or payment | 1.8% → 1.4% | 19.3% → 8.8% | 30.3% → 12.1% |
| Delivery | 3.3% → 1.4% | 8.2% → 3.3% | 23.9% → 12.7% |
| Bank notice | 1.6% → 2.0% | 13.3% → 13.3% | 36.8% → 21.1% |
| Newsletter or marketing | 0.6% → 0.6% | 7.0% → 2.6% | 11.6% → 6.2% |

### 9.3 Errors (counts and terms only; no message text is stored)

**False alarms**

- *Where they come from:*
  - **New batch test:** 78 → 25. All of them are CEAS mailing-list mail with links.
  - **First build test:** 52 → 12. These are Enron and SpamAssassin mail. Most of the remaining 12 mention payment,
    bank or account matters.
  - **E-PhishLLM:** 542 → 256.
- *What pushes them up:* both models are pushed by "your", "click", "view", link tokens, "payment" and "account". On
  E-PhishLLM, the polite business wording ("best", "dear", "regards", "manager", "shipment", "urgent") pushes them,
  less so in the new model.

**Missed phishing**

- *New batch test:* 36 for both models, nearly all HTML messages with links.
- *First build test:* 29 → 79. The new model misses more 2004–2006 Nazario phishing at its stricter line. At the same
  line (re-lined), the old model misses 77, so the loss comes from the thresholds, not the weights.
- *E-PhishLLM:* 294 → 445, mostly account-security phishing in plain prose with no links.

**By source and format**

- Every false alarm in the new batch test is non-HTML mailing-list mail.
- Every missed phishing message there is Phishing Pot HTML mail.
- No non-English mail was evaluated: the model isn't built for it.

### 9.4 What the numbers mean

- **What the new weights do better:** on modern real phishing (Phishing Pot), ROC-AUC rose from 0.965 to 0.992. At
  about 2.5% false positives, the new model catches 89% where the re-lined old model catches 66%.
- **Where they tie:** on the first build's test set, the weights are as good as before (ROC-AUC 0.997 against 0.995;
  same recall at the same false-positive rate).
- **Where they are slightly worse:** on generated modern-style mail, ROC-AUC fell from 0.965 to 0.956.
- **Why the deployed figures move so much:** much of the drop in false alarms comes from the stricter thresholds, and
  so does the 6-point fall in High recall on the first build's test set.
- **What isn't improved:** genuine modern transactional mail. Both models still flag an invented, genuine shipping
  notice as High (§10). The legitimate training mail is 2002–2008 mailing-list mail, so this data can't teach what
  today's receipts and alerts look like.

## 10. Integration decision and compatibility

**Not made the default.** Under the brief, a new model replaces the production model only if it clearly performs
better.

**Mixed results:**
- *Better:* false alarms fall everywhere, and it catches more modern real phishing at the same false-alarm rate.
- *Worse:* High-line recall on the first build's test set drops from 96.4% to 90.1%.
- *Slightly worse:* its ranking on generated modern-style mail.

**Licence:** its phishing training data is CC BY-NC 4.0. Shipping it as the default, or releasing its weights, is
appropriate only if SafeShield stays non-commercial, with attribution to Phishing Pot (`github.com/rf-peixoto/phishing_pot`).

**Compatibility, verified:**

- The new model loads through the app's unchanged code (`inference.classifier()`) when `EMAIL_CLASSIFIER_VERSION` is set.
- It passes the weights checksum, and it returns the same output fields (`status`, `prediction`, `level`, evidence,
  `model_version`).
- With the variable unset, the app loads `…2026.11.29` exactly as before.

**Invented test emails** (`.example` addresses):

| Email | Old model | New model |
|---|---|---|
| Account-verification phish | High | High |
| Genuine shipping notice | High (false alarm) | High (false alarm) |
| Library newsletter | Not phishing | Not phishing |

**Project checks:** 920 tests passed; ruff clean; pyright 0 errors. Nothing in `backend/`, `frontend/`, the URL or the
HTML pipelines changed.

## 11. Changes made

| Path | Change |
|---|---|
| `.gitignore` | `SafeShield_Email_Datasets_New/` added: it holds real mail and one file of personal data |
| `src/email_detection/data/build_new.py` | New: reads, maps, deduplicates and splits the second batch. Reuses the first build's parser, masking and near-duplicate code |
| `src/email_detection/training/continue_train.py` | New: continues the deployed model, then calibrates and sets thresholds on validation |
| `src/email_detection/training/compare.py` | New: scores old and new models on identical sets |
| `models/email_detection/email-tfidf-svm-private-2026.11.30/` | New checkpoint; the old one is untouched |
| `data/processed/email_new/` | Cleaned records and manifest (git-ignored) |
| `reports/email_pipeline_v2/` | Build, training and comparison logs and results, confusion matrices, this report |
| `reports/email_pipeline/test_access_log.jsonl` | Two logged reads of the first build's test split (§9) |

Nothing in `SafeShield_Email_Datasets_New/` was modified, extracted to disk or deleted.

## 12. What would fix the false alarms

The problem is the data, not the method. What's needed is **real, modern legitimate mail**, HTML included:

- bank and payment notices;
- receipts and order confirmations;
- delivery updates;
- password resets and sign-in alerts;
- university and workplace mail;
- newsletters.

Ideally it would come with headers, from the kind of senders SafeShield's users get. Even a few thousand consented,
name-masked messages would do more for false alarms than any of the sets in this batch. Until then, any model trained
here learns "old mailing list = safe", and a modern genuine notice keeps looking like phishing.
