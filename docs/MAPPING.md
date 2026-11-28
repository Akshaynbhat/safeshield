# The brief, mapped to the code

## Expected features

| Asked | State | Where | What is missing |
|---|---|---|---|
| Analyse messages | Built | `backend/text/scams.py`, `scam_classifier.py`, `scam_score.py`; `POST /api/cases/analyze` | |
| Analyse emails | Partial | Same path, pasted text | No `.eml` upload, headers or sender checks; no email accuracy |
| Analyse URLs | Built | `backend/text/analysis.py`, `links.py`, `url_model.py`, `threat_list.py`; `backend/api/app/address.py` | |
| Scams, phishing, fake payments, impersonation | Mostly | Rule categories and advice in `scams.py`, `backend/api/app/safety.py` | Job, investment and telecom scams are weakest |
| Safe / Suspicious / Potentially Fraudulent | Partial | `risk._level`; `frontend/src/case/VerdictCard.tsx` | The three names. Inconclusive must not be shown as Safe |
| Suspicious phrases and URL indicators | Built | `ScamAnalysis.signs`, `LinkAnalysis.signs`; the case page | A model-only score has no rule to name |
| Explainable risk score | Built | `risk.py`, `explanation.py` | No single calibrated overall probability |
| Analysis history | Built | `store.py`; Cases page | |
| Dashboard | Built | `report.build_overview`; Overview page | |

## Stretch goals

| Asked | State | Where | What is missing |
|---|---|---|---|
| Combined text and URL assessment | Built | `risk.build_unified_risk` | |
| Admin feedback | Built (28 Nov) | `review.py`, `admin.py`, `feedback.py`; Review page | Reviews are one person's judgement, not ground truth |
| False positive and false negative evaluation | Built | `backend/text/evaluation/`; `docs/EVALUATION.md` | Not shown in the dashboard; saved figures are from earlier code |

## Technical expectations

| Asked | In this project |
|---|---|
| NLP or text classification | MuRIL fine-tuned here |
| URL parsing, rule or ML features | Address rules, lookalike domains, logistic URL model, host model |
| Precision, recall, F1, confusion matrix | `docs/EVALUATION.md` and `backend/text/evaluation/results/` |

## Suggested datasets

| Suggested | Used |
|---|---|
| Public phishing URL datasets | PhishTank, Phishing.Database, PhreshPhish, OpenPhish; Common Crawl for genuine pages |
| SMS spam datasets | IMC 2025 smishing reports, IIIT-Delhi 2011, junioralive india-spam-sms, paulpriyam, scam-shield |
| Small labelled safe and scam set | Development and final sets of real Indian messages |

Licences differ, and two sets state none: [DATASETS.md](DATASETS.md).

## Beyond the brief, carried over because it is text or URL work

Claim splitting and fact comparison (`claims.py`, `verification.py`), accounts, security protections, PDF report, offline
replay and the browser extension.

## Next work, in the order the brief ranks it

1. The three category names (core feature).
2. ~~Admin feedback (stretch).~~ Built 28 November, with mandatory review.
3. Sample emails, and an evaluation view for the demo.
