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

Set up once with [SETUP.md](SETUP.md). Then, from this folder:

```powershell
.venv312\Scripts\python tools/start_demo.py
```

Dashboard: http://localhost:5183. API: http://localhost:8010 (its map is at `/docs`).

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

| Part | In Git | Where |
|---|---|---|
| App, training and evaluation code, results, labels (hashes only) | Yes | `backend/`, `evaluation/`, `data/` |
| URL model, host model, popular-domain list, score weights | Yes | `backend/text/` |
| Trained message model (475 MB) | **No** | `local_data/models/` |
| Downloaded datasets, folds, annotation sheets | **No** | `local_data/` |
| Dedicated URL classifier weights, `model.npz` (5.4 MB) | **No**: [GitHub Release `url-charlr-2026.11.28`](https://github.com/bhuvanbapat/SafeShield/releases/tag/url-charlr-2026.11.28) | `models/url_detection/url-charlr-2026.11.28/` |
| Email and website HTML model weights | **No**: rebuild with `reports/email_pipeline/EMAIL_MODEL_REPORT.md` and `reports/html_pipeline/HTML_MODEL_REPORT.md` | `models/email_detection/`, `models/html_detection/` |

**URL classifier weights:** download `model.npz` from the release above and put it in `models/url_detection/url-charlr-2026.11.28/`, next to its `metadata.json`. Its SHA-256 must be `cc8923adfb8850fc374bce2bd30e194d1b9d91a5d20dffae551433a8343c71cd` (`weights_sha256` in that `metadata.json`). The app checks it on load; without it, the classifier reads `unavailable` and the older URL model is used. The release notes carry the training data licences and attributions (CC0, MIT, Apache-2.0, CC BY 4.0, PhishTank).

```powershell
gh release download url-charlr-2026.11.28 --repo bhuvanbapat/SafeShield --pattern model.npz --dir models/url_detection/url-charlr-2026.11.28
```

`local_data/` exists only on the machine this project was created on. **Back it up**: without the model the app falls back
to a weaker public one. [docs/ORIGIN.md](docs/ORIGIN.md) lists the hashes.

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
