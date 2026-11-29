# Models

> The message model and the first link model were carried over from TrustFeed unchanged. The dedicated URL classifier
> at the end was added here.

| | Message model | Link model |
|---|---|---|
| What | `google/muril-base-cased`, fine-tuned here as scam or not | Logistic regression on hashed pieces of the address (2^20 weights) |
| File | 475 MB, not in the repository. SHA-256 `347ce44b…`, all six files listed in `scam_model_finetune.json` | `url_model.npz`, in the repository |
| Trained on | 21,775 messages from scam-shield after relabelling, 880 LLM-written, 1,733 real Indian. 2 epochs | 558,498 links in the training split, sampled and weighted |
| Reads | 128 tokens, so longer messages also in windows of 64 | The address only |
| Doesn't see | Links, phones and numbers (masked) | The page, the domain's age |
| Turned into a level by | `scam_score.py`: model + strong rule. High above 0.92 by wording alone | Lines by kind of host. High at most |
| Known faults | Flags 30% of genuine service messages Moderate or above, half of genuine Hindi ones. Misses reward-points and some telecom scams. Weaker on LLM-written English than the model it replaced | Blind to short links and IDs on shared platforms, which are reported as such. Weak on bare `.in` domains |
| Fallback | Public `rasheq/scam-shield-distilbert`, named in the result, Moderate at most | Address rules and lookalikes |

**Decisions, with the evidence for each**

| Decision | Evidence |
|---|---|
| Keep the MuRIL weights, 2 epochs | Three-fold log loss 0.282 against 0.293 for 4 epochs |
| Score = model + strong rule. Seven other facts dropped | Log loss 0.31 against 0.35. PR-AUC on real messages 0.61 against 0.40. They were masked in scams and whole in adverts |
| A line for High by wording, 0.92 | The lowest at which at most 10% of genuine messages of each kind reach it, on development data |
| Checks that found nothing add nothing. Critical needs a sure check or two High ones | 30 of 631 adverts read Critical before, 1 after |
| Short codes on short domains can't be judged | 81 genuine and 2,028 phishing in training: the model had learned the shape |
| Windows for long messages, Moderate at most | Padded scams caught 38% to 76%. Uncapped, service false alarms rose from 22% to 30% |
| Hindi and `.apk` rules | 0 of 1,679 real genuine development messages. Typed Hindi scams reading Low: 16 of 40 to 8 |
| Wording with nothing to act on isn't counted | 0 of 54 real scams, 70% of real chats |
| No new model, no weight editing | No gap that a model is shown to close |

**To move the message model:** `python -m backend.text pack-scam-classifier m.zip`, copy it, `install-scam-classifier m.zip`, `check-scam-classifier`. Publishing the weights needs a decision: some training text has no stated licence or is AGPL.

## Dedicated URL classifier (added 28 Nov 2026)

`url-charlr-2026.11.28` is the second link model and sits alongside the older one, which it doesn't replace. It is
character 3–5-gram TF-IDF (hashed to 2^20) with logistic regression, trained on 791,539 deduplicated URLs from seven
public datasets. They were split by registered domain, and the 28 Nov feeds were held out for testing only. At run time
it is pure Python and NumPy (`src/url_detection/inference.py`), with the weights checked by SHA-256 when they load.

| | |
|---|---|
| Weights | `models/url_detection/url-charlr-2026.11.28/model.npz` (5.35 MB). Not in git: on GitHub Release `url-charlr-2026.11.28`, fetched by `python -m src.download_models` |
| How the app uses it | `src/url_detection/fusion.py`: the larger of the older and new risks. The older model decides on popular and vetted domains and shared platforms. Short links can't be judged. A model's figure is placed within its level by how far it is past its line (High 0.60–0.79, Moderate 0.30–0.59). An address reads Critical (0.88–0.94) only when a strong lookalike or bait-domain rule and a URL model at High agree: 0 of 75,741 genuine validation links met both (`reports/url_pipeline/strong_link_validation.json`) |
| Test split, app link risk at High | Recall 38.5% → 56.4%, false positives 0.42% → 0.89% (`reports/url_pipeline/independent_evaluation.md`) |
| Test split, Moderate or above | Recall 49.0% → 66.8%, false positives 1.21% → 2.14% |
| Known faults | Short, bare, unfamiliar domains (most false alarms). Hosting services that give out random subdomains. On its own it flags real sign-in pages of popular sites, which is why the older model decides there (`reports/url_pipeline/error_analysis.md`) |
| Turning it off | `URL_CLASSIFIER=off` |

These are measured on public datasets with about 59% malicious URLs. They are signals, not proof of how it does on the
links a person receives.

## Email phishing model (added 29 Nov 2026)

**The default since 30 Nov 2026 is `email-tfidf-svm-private-2026.11.30`.** It's the model below, trained further on new
mail only.

| | |
|---|---|
| Vocabulary | The same as the 29 Nov model: people's names stay out |
| Starting point | The saved weights, held close to them while training |
| New training mail | 1,231 recent real phishing emails from [Phishing Pot](https://github.com/rf-peixoto/phishing_pot) (2022–2026, English, each one asking for a login, payment, account details or money), and 16,059 CEAS 2008 and SpamAssassin legitimate emails |
| How the new mail was checked | Duplicates removed within the new batch and against the first model's data |
| Weights | GitHub Release `email-tfidf-svm-private-2026.11.30` |
| Licence | Phishing Pot is CC BY-NC 4.0, so this model is for **non-commercial use only** |

Compared on the same sets as the 29 Nov model:

| Set | 29 Nov model, High line | This model, High line |
|---|---|---|
| Recent real phishing test | 7.9% false positives | 2.5% false positives; recall unchanged at 89% |
| First model's test set | 96.4% recall, 1.29% false positives | 90.1% recall, 0.30% false positives |

The lower recall on the first model's test set comes from stricter lines, not weaker weights. Both models still flag
some modern genuine receipts and delivery notices, because neither has modern legitimate mail to learn from. Full
figures: `reports/email_pipeline_v2/EMAIL_CONTINUED_TRAINING_REPORT.md`.

`EMAIL_CLASSIFIER_VERSION=email-tfidf-svm-private-2026.11.29` goes back to the earlier model.

**The model it continues from:** `email-tfidf-svm-private-2026.11.29` is word 1–2-gram and character 3–5-gram TF-IDF with
a linear SVM, Platt-calibrated. It uses the same recipe as `email-tfidf-svm-2026.11.29`, with people's names kept out of
the vocabulary.

- **Training data:** 3,460 Nazario phishing emails (2004–2022) and 5,727 legitimate emails from Enron and SpamAssassin.
- **Masking:** corpus fingerprints are masked before the model reads anything.
- **Run time:** pure Python, from `src/email_detection/inference.py`.

| | |
|---|---|
| Weights | `models/email_detection/email-tfidf-svm-private-2026.11.29/model.npz` (2.2 MB). Not in git: on GitHub Release `email-tfidf-svm-private-2026.11.29`, fetched by `python -m src.download_models` with the default above. The earlier `email-tfidf-svm-2026.11.29` isn't released: its vocabulary held name fragments of people in the Enron corpus |
| Test (2024–2025 phishing, held-out legitimate groups) | Name-free version at High: recall 96.4%, precision 93.6%, false positives 1.29%, PR-AUC 0.988. Original: 96.7%, 93.4%, 1.34%, 0.989 |
| Known faults | Legitimate mail is 1999–2003 office and list mail, so modern HTML newsletters (13% flagged on a set of only 23) and non-English mail may read high. 37% of spam reads High |
| In the app | `email_analysis`: shown with the result, holds it above Low when it flags, never scored |
| Turning it off | `EMAIL_CLASSIFIER=off` |

## Website HTML phishing model (added 29 Nov 2026)

`html-hybrid-2026.11.29` is LightGBM on 54 structural page features, plus the scores of a page-text TF-IDF model and a
markup-token TF-IDF model. Those two scores are out-of-fold in training.

- **Training data:** 36,020 PhreshPhish pages from July 2024 to September 2025.
- **Reading:** pages are read statically by `src/html_detection/dom.py` and never fetched, rendered or run.
- **Run time:** pure Python, from `src/html_detection/inference.py`, with the trees exported to JSON.

| | |
|---|---|
| Weights | `models/html_detection/html-hybrid-2026.11.29/` (`model.npz` 7.0 MB and `trees.json.gz` 1.2 MB). Not in git: on GitHub Release `html-hybrid-2026.11.29`, fetched by `python -m src.download_models` |
| Test (Sep–Dec 2025, domains and kits never seen) | At High: recall 65.4%, precision 96.8%, false positives 1.22%, PR-AUC 0.942 |
| Known faults | Misses pages that copy a genuine site's content (German classified-ad scams). 18% false positives on another collection's pages (`webs.json`), and 8% on genuine brand homepages. Spanish and French genuine pages are flagged more often |
| In the app | `page_analysis`, for HTML sent in the new `html` field: shown with the result, holds it above Low when it flags, never scored |
| Turning it off | `HTML_CLASSIFIER=off` |

## AI reading of opened links (added 29 Nov 2026)

`backend/api/app/link_ai.py` asks the contextual AI's model (NVIDIA Nemotron by default) to read an **opened** page.

- **What it reads:** where the link ends up, domain age, threat lists, the URL models' scores, the page's brand claims,
  form fields and targets, and a masked excerpt of its text. Never a bare address.
- **What it answers:** a verdict, a confidence and reasons tied to that evidence.
- **How its answer is checked:** a brand claim on the brand's own domain is dropped, unsupported warnings are dropped, and
  a "legitimate" reading never overrides a threat list or a measured High.

| | |
|---|---|
| Status | Built and tested with a stand-in model. **Not yet measured**, as no key was configured where it was built |
| Measure | `python -m src.url_detection.training.measure_link_ai` (needs the key; PhreshPhish validation pages, 200 phishing and 200 genuine; `--dry-run` shows what is sent). Results go to `reports/url_pipeline/link_ai_measurement.json` |
| In the app | `link_ai`: shown, can hold a result above Low, never scored |
| Turning it off | `LINK_AI=off` |
