# Problem statement compliance (AI-PS01)

Against [PROBLEM_STATEMENT.md](PROBLEM_STATEMENT.md), typed from the event's image. Checked 28 November 2026 on the code
in this folder. "Verified" means a test or a run shows it, named in the last column.

## Core features (mandatory)

| Requirement | State | Where | Evidence | Missing / next |
|---|---|---|---|---|
| Classify SMS as Safe / Suspicious / Potentially Fraudulent | Implemented, needs improvement | `risk._level`, `VerdictCard.tsx` | `test_risk.py`, scenarios | Shows five levels (Low, Moderate, High, Critical, Inconclusive), not the brief's three names. A mapping (Low = Safe-looking, Moderate = Suspicious, High/Critical = Potentially Fraudulent) is a wording change still to make; Inconclusive must never read Safe |
| … emails | Partial | Same path, pasted text | S3 scenario | No `.eml`, headers or sender checks; no email accuracy measured |
| … URLs | Implemented and verified | `links.py`, `url_model.py` | `test_links.py`, `test_risk.py`, S6 | |
| Identify suspicious phrases and URL indicators | Implemented and verified | `ScamAnalysis.signs`, `LinkAnalysis.signs`, contextual quotes | `test_scams.py`, `test_scenarios.py` | |
| Explainable risk score | Implemented and verified | `risk.py`, `explanation.py` | `test_explanation_consistency.py` | |
| Analysis history | Implemented and verified | `store.py`, Cases page | `test_history_replay.py`, browser run | Now shows review status |
| Dashboard | Implemented and verified | Overview, Cases, case page, Review page | Frontend tests, browser run | |

## Stretch goals

| Requirement | State | Where | Evidence |
|---|---|---|---|
| Combined text and URL risk | Implemented and verified | `risk.build_unified_risk` | `test_risk.py`, S6 |
| Admin feedback: mark predictions correct or incorrect | **Implemented and verified (new)** | `review.py`, `admin.py`, `feedback.py`, `Review.tsx` | `test_review.py` (23 tests), browser run |
| False positives and false negatives on labelled examples | **Implemented and shown (29 Nov)** | Admin > Evaluation (`evaluation.py`, `Evaluation.tsx`), `backend/text/evaluation/` | `test_evaluation.py`; 62 invented labelled cases run through the live pipeline |

## Technical expectations

| Requirement | State |
|---|---|
| NLP or text classification | MuRIL fine-tuned here |
| URL parsing, rule or ML features | Built |
| Precision, recall, F1, confusion matrix | **In the dashboard (Admin > Evaluation, 29 Nov)**: binary and three-way matrices, per class, by channel and language; the scripts still measure the real development split |

## Beyond the brief (from the SmartShield directive, not the event)

Mandatory review before any verdict, contextual reading, feedback states, controlled retraining and the model registry.
These are improvements, not event requirements; the brief only asks for an admin correct/incorrect option.

## Next, in the brief's order

1. Show the three names the brief uses, mapped from the five levels, with Inconclusive kept apart.
2. Email: accept `.eml`, read sender and reply-to, measure on a labelled email set (candidates in DATASET_ENGINEERING.md).
3. ~~An evaluation view in the dashboard~~ Done 29 November: Admin > Evaluation.
