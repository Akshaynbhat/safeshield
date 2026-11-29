# Scam, Phishing and Digital Fraud Detection (AI-PS01)

Analyses suspicious messages, emails (as pasted text) and URLs. It returns a risk level and score, the warning signs
with the exact words that raised them, and what to do next. Every check is saved, with a dashboard of results.
Results are signals for a person to review, not proof. Users see the AI result at once; their feedback goes to an
administrator for verification, and only verified, training-approved samples can reach a future model
([docs/SAFESHIELD_FEEDBACK_ARCHITECTURE.md](docs/SAFESHIELD_FEEDBACK_ARCHITECTURE.md)). The app is currently named TrustFeed on screen.

This prototype was extracted from the text and URL parts of an earlier project, TrustFeed: see [docs/ORIGIN.md](docs/ORIGIN.md).

## Where it stands against the brief

| Asked | State |
|---|---|
| SMS and URL analysis | Built |
| Email analysis | Built: a pasted email or `.eml` text goes through the scam checks and the email model (shown with the result, not scored) |
| Safe / Suspicious / Potentially Fraudulent | Built: Likely safe, Suspicious, Potentially fraudulent, plus Inconclusive, beside the level |
| Suspicious phrases and URL indicators | Built |
| Explainable risk score | Built |
| Analysis history and dashboard | Built |
| Combined text and URL assessment (stretch) | Built |
| Admin feedback, correct or incorrect (stretch) | Built: user feedback, administrator verification, training eligibility |
| False positive and false negative evaluation (stretch) | Built, figures from earlier code |

Details: [docs/MAPPING.md](docs/MAPPING.md) and [docs/PROBLEM_STATEMENT_COMPLIANCE.md](docs/PROBLEM_STATEMENT_COMPLIANCE.md).
Work in progress: [docs/SMARTSHIELD_DEVELOPMENT_TRACKER.md](docs/SMARTSHIELD_DEVELOPMENT_TRACKER.md). The brief: [docs/PROBLEM_STATEMENT.md](docs/PROBLEM_STATEMENT.md).

## Run it

One command, from this folder, with any Python 3 and Node 18 or later installed:

```powershell
python tools/start_demo.py
```

The first time, it asks once (yes or no) and then sets everything up (`tools/setup.py`): a Python 3.12 environment, the
packages (PyTorch with GPU support when an NVIDIA GPU is found), every model, and the dashboard's packages. This takes a
while once, mostly downloading about 4 GB. Every later start checks the models in a second or two. If one is missing or
damaged, it lists it and asks yes or no before installing; then it starts the app. No model needs installing by hand.

Dashboard: http://localhost:5183. API: http://localhost:8010 (its map is at `/docs`).

The one optional extra is the contextual AI reading (Nemotron). It needs an API key, which is never committed: put
`CONTEXTUAL_AI_PROVIDER=openai` and `CONTEXTUAL_AI_API_KEY=...` in a `.env` file. Without one, that reading is skipped.
Everything else works without it.

To verify feedback, sign up in the dashboard, then give that account the administrator role (a second administrator is
needed to verify your own test submissions and to approve training data):

```powershell
.venv312\Scripts\python -m backend.api.app.auth grant-admin you@example.com
```

For a local demo, a sample administrator can be made instead: `admin@123.example`, password `adminadmin`. Its password is
public, so never run this on a shared deployment:

```powershell
.venv312\Scripts\python -m backend.api.app.auth seed-demo-admin
```

## Accuracy, and what the figures describe

| Measured | Result |
|---|---|
| Real scam messages reading High or Critical (56 scams in a set of 1,691) | 80% |
| Genuine messages reading High or Critical, same set | 3.9% |
| Real scams reading Moderate or above | 91% |
| Precision / F1 at High, at 3% scams | 42% / 0.55 |
| Unseen phishing links reading High, by address alone | 61 to 80% |

**These were measured on TrustFeed commit `55e03ca`. The code here has not been measured on the final sets.**
Job and investment scams have no labelled real examples, and no accuracy was measured on emails.
Read [docs/EVALUATION.md](docs/EVALUATION.md) and [docs/DATASETS.md](docs/DATASETS.md) before quoting any figure.

## What is committed and what isn't

Every model the app uses, where it comes from, and what it is for. Each file is checked by SHA-256 before it is used,
and a file that doesn't match is never kept.

| Model | Used for | Size | How it arrives |
|---|---|---:|---|
| Email model `email-tfidf-svm-private-2026.11.30` (default) | Email phishing reading | 2.3 MB | **In the repository** (`models/email_detection/`) |
| Email model `email-tfidf-svm-private-2026.11.29` (the version before) | Fallback via `EMAIL_CLASSIFIER_VERSION` | 2.2 MB | **In the repository** |
| URL classifier `url-charlr-2026.11.28` | Link risk from the address | 5.2 MB | **In the repository** (`models/url_detection/`) |
| Website HTML model `html-hybrid-2026.11.29` | Pasted or uploaded web pages | 8.0 MB | **In the repository** (`models/html_detection/`) |
| Older URL model and host-name model | Links on popular sites and platforms; host names | 3.0 MB | **In the repository** (`backend/text/`) |
| Trained scam-message model (MuRIL, 17 Indian languages) | SMS, WhatsApp and message text | 463 MB | Offered at start (yes or no), then downloaded once from GitHub Release `scam-classifier-in-2026.11.25` |
| `dslim/bert-base-NER` | Names, places and organisations in claims | 414 MB | Offered at start (yes or no), then downloaded once from Hugging Face (pinned revision) |
| `all-MiniLM-L6-v2` and `DeBERTa-v3-base-mnli-fever-anli` | Checking claims against sources | 451 MB | Offered at start (yes or no), then downloaded once from Hugging Face (pinned revisions) |

**How the downloads are triggered.** `python tools/start_demo.py` runs `src/download_models.py` before every start.
- **When every model is in place,** it checks them in a second or two and moves on.
- **When one is missing or damaged,** it lists it with its size and asks yes or no. On yes it installs it into the
  right place; on no (or with nobody to answer) the app starts without it and asks again next time.
- **To see the state without downloading,** run `python -m src.download_models --list`.

**If a download fails** (offline, say), the app still starts. The part that needs the missing model says it is
unavailable instead of guessing.

| Not in git | Where |
|---|---|
| Downloaded datasets, folds, annotation sheets | `local_data/` |
| `email-tfidf-svm-2026.11.29`: its vocabulary holds fragments of people's names | Not shipped |

Training data licences and attributions:

- Scam-message model: scam-shield SMS and Gemini-written Indian messages, both CC BY 4.0, plus real Indian messages:
  - IMC 2025 reports, CC BY 4.0;
  - junioralive, MIT;
  - IIIT-Delhi 2011 and one person's SMS, no licence stated;
  - pennywise bank alerts, AGPL-3.0.
- URL classifier: CC0, MIT, Apache-2.0, CC BY 4.0, PhishTank.
- Website HTML model: PhreshPhish, CC BY 4.0.
- Email model: Nazario, CC BY 4.0; SpamAssassin public corpus; Enron, with names removed. The default version is
  also trained on [Phishing Pot](https://github.com/rf-peixoto/phishing_pot) by
  [rf-peixoto](https://www.linkedin.com/in/rf-peixoto) (CC BY-NC 4.0: **non-commercial use only**, so that model and its
  weights are too), on CEAS 2008 legitimate mail (via Dror Rabin's Hugging Face set and PhishMMF, MIT), and on
  SpamAssassin ham (via PhishMMF).

[docs/ORIGIN.md](docs/ORIGIN.md) lists the hashes.

## Tests

```powershell
.venv312\Scripts\python -m pytest backend/api/tests -q
```
```powershell
.venv312\Scripts\python -m pytest backend/text -q
```
```powershell
.venv312\Scripts\python -m pytest tests/url_detection -q
```
```powershell
npm --prefix frontend run check
```

## Layout

| Folder | Holds |
|---|---|
| `backend/api` | The web API, scoring, history, accounts, reports |
| `backend/text` | Message and URL checks, models, training and evaluation scripts |
| `src/url_detection` | The dedicated URL classifier: dataset audit and build, features, training, evaluation, inference ([reports/url_pipeline](reports/url_pipeline)) |
| `evaluation/stress` | Text and URL stress tests and their recorded results |
| `frontend` | The dashboard (React) |
| `extension` | Optional browser extension for selected text and links |
| `data` | Invented sample cases |
| `docs` | Brief, mapping, datasets, models, evaluation, history |
