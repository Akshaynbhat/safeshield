# Dataset research and engineering (28 November 2026)

The sets already in use, their licences and weaknesses are in [DATASETS.md](DATASETS.md) (26 November 2026). This page adds
the research done on 28 November, what was prepared from data already on this machine, and what still needs a decision.

## What was done, and what was not

| | State |
|---|---|
| Earlier research (26 Nov): papers, Hugging Face, GitHub, IEEE DataPort, government portals | Done then; listed in DATASETS.md |
| New search for email, Hindi and Indian-language candidates | **Partial**: three web searches, results below. Licences marked "not verified" were not read on the source page |
| Downloads | **None**. Downloading needs the owner's approval per file |
| Hard negatives, hard positives, splits | **Built** from the development split on this machine: `local_data/prepared/v1` |
| Ambiguous collection | **Blocked**: rebuilding the unclear reports needs `scikit-learn` (`requirements-eval.txt`), not installed in `.venv312` |
| Human labelling | None. Every label is a source's or one AI annotator's |

## New candidates (not downloaded)

| Candidate | Where | What the search showed | Licence | Fit |
|---|---|---|---|---|
| MeAJOR Corpus (2025) | [arXiv 2507.17978](https://arxiv.org/abs/2507.17978) | 135,894 emails merged from Enron, Nazario, SpamAssassin, TREC, CEAS-08, Ling-Spam and others, phishing and legitimate | Not verified; download location not found | Emails: the gap the brief names. Old and mostly Western |
| Toth et al., labelled email set (Nov 2025) | [arXiv 2511.21448](https://arxiv.org/abs/2511.21448) | Phishing, spam and legitimate, tagged human- or LLM-written | Not verified | Keeps spam apart from phishing, as needed here |
| zefang-liu phishing-email-dataset | [Hugging Face](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/blob/main/README.md) | A copy of a Kaggle set | LGPL-3.0 per its card | A copy; the original's terms also apply |
| Teddyha phishing_benign_email_dataset | [Hugging Face](https://huggingface.co/datasets/Teddyha/phishing_benign_email_dataset) | Phishing and benign emails | Not verified | Unknown origin: check before use |
| CEAS-08 curated | [Zenodo 8339691](https://zenodo.org/records/8339691) | One file, CEAS_08.csv, 449.3 MB | Not verified | Spam/phishing, 2008 |
| Spam SMS in Hindi | [IEEE DataPort](https://ieee-dataport.org/documents/spam-sms-hindi-language) | 3,894 messages, spam or ham, from students | Needs a DataPort account; DATASETS.md found a subscription was required | Hindi, but spam versus ham, not fraud |
| Hinglish and English financial scam text | [Hugging Face](https://huggingface.co/bolewara/hinglish-scam-text-dataset) | 3,787 rows; only 35 Hinglish scams, hand-written | Not verified | Synthetic; evaluation of Hinglish wording at most |
| SMS Spam Multilingual Collection | [Hugging Face](https://huggingface.co/datasets/ashu0311/SMS_Spam_Multilingual_Collection_Dataset/blob/main/README.md) | Hindi is machine-translated from English | Not verified | Rejected for Hindi: translation isn't real Hindi messaging |
| Spam SMS in Dravidian languages | [NIT Silchar page](https://sites.google.com/cse.nits.ac.in/ramanujamge/publications/datasets-offered) | Spam and ham in English, Tamil, Telugu, Kannada, Malayalam | Not verified | Spam, not fraud; other Indian languages |
| NLPAICS 2026 telecom SMS set | [ACL Anthology](https://aclanthology.org/2026.nlpaics-1.7.pdf) | Large, multilingual, spam and smishing | Proprietary | Not available |
| SMS phishing systematic review (2026) | [arXiv 2604.11429](https://arxiv.org/pdf/2604.11429) | A survey, for further leads | n/a | Reading list |

**Still not found:** a public, real, labelled set of genuine Indian notifications (bank, UPI, KYC, telecom, delivery,
government, SaaS) recent enough to be current. The best real genuine messages remain the PennyWise bank alerts (AGPL-3.0,
local only) and the service and bank-alert rows of the development split. Genuine SaaS and API-key notices have no source
at all: the scenarios use invented ones.

## Acquisition log

| Source | Outcome |
|---|---|
| Everything in DATASETS.md | Downloaded before 28 Nov; on this machine under `local_data/datasets` |
| Candidates above | Not downloaded. Each needs a decision: licence read on the source page, then approval to download |
| IEEE DataPort, NLPAICS 2026 | Need an account or are proprietary. Not bypassed |
| Machine-translated Hindi, rejected sets in DATASETS.md | Rejected |

## The prepared collections (v1)

`python -m backend.text.prepare_datasets --version v1`, 28 November 2026. Text in `local_data/prepared/v1` (not in Git);
counts in [prepared_v1_stats.json](../backend/text/evaluation/results/prepared_v1_stats.json).

* **Input:** the development split of `labelled.jsonl` (1,733 rows). The final split was read only as hashes of its masked
  texts, to keep anything identical or near-identical out. None was found, as the split already groups near-duplicates.
* **Cleaning:** NFKC normalisation, the model's masking, case-folding. Exact duplicates: 0. Conflicting labels: 0.
  Near-duplicate pairs at 0.8: 0 (the source merged them at 0.62 before splitting).
* **Categories kept apart:** legitimate (service, bank alerts, chat), spam_marketing (adverts), smishing (scam reports).
  Adverts are never counted as fraud.

| Collection | Rows | Made of |
|---|---:|---|
| Hard negatives | 352 | 143 legitimate and 206 adverts that use words scams use (OTP, KYC, verify, blocked, expire, payment…) or that the rules flag; plus 3 invented scenarios |
| Hard positives | 43 | 39 real scams with no strong rule sign (8 in Devanagari), plus 4 invented scenarios |
| Ambiguous | 0 | Blocked, see above |
| Train / validation | 1,397 / 336 | Split by near-duplicate group, 80 / 20, by hash |

Synthetic rows are marked `is_synthetic` and `split: evaluation_only`. Every row keeps its id, source and licence.

**Read before using them:** the hard collections come from the same development messages the live model was trained on,
so they can measure a *new* candidate only against out-of-fold scores of the live model (as `run_app_eval --split dev`
does), never against the live model's own scores. 39 real hard positives are too few for a rate better than ±15 points.
