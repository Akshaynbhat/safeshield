# Current-state audit (28 November 2026)

The project folder is `AI-PS01-Scam-Detection`; on screen the app is still named TrustFeed, and the brief calls it
SmartShield. This describes the code as found at commit `a7e07c0` (the only commit, working tree clean), before the work of
28 November, and checked by running it. Older audits in `docs/history/` describe TrustFeed, not this code.

## How it was checked

| Check | Result on `a7e07c0` |
|---|---|
| `pytest backend/api/tests backend/text` | 648 passed |
| `ruff check backend`, `pyright` | Clean, 0 errors |
| `npm --prefix frontend run check` (types, lint, 42 tests, build) | Passed |
| Live model on this machine | Present; every file matches the recorded SHA-256 (`fallback_reason()` is None) |
| Scenario run through the whole app with the live model | 8 of 8 behave as expected: [results.json](../evaluation/scenarios/results.json) |

## What happens to a submission (traced in the code)

| Step | Where | State |
|---|---|---|
| Input | `POST /api/cases/analyze` (`main.py`), text up to 20,000 characters and/or a URL. Email only as pasted text | Implemented, tested |
| Preprocessing | `normalise.for_reading`, `scam_classifier.mask` (links, phones, emails, long numbers to tags) | Implemented, tested |
| Message model | MuRIL fine-tuned here (`scam_classifier.py`), 128 tokens plus windows for long text; public DistilBERT fallback | Implemented, tested (tests run without it) |
| Rules | `scams.find_signs`: strong and weak signs by category | Implemented, tested |
| Score | `scam_score.py`: logistic fit of model score and strong-rule flag | Implemented, measured on earlier code |
| URL | `links.investigate_link`, `url_model.py`, `link_model.py`, threat feeds, lookalikes, optional live fetch with consent | Implemented, tested |
| OCR | **Missing**. This project takes typed text and links; code paths for picture text are dormant | Not in the brief's core |
| Unified risk | `risk.build_unified_risk`: measured components only, Inconclusive when unmeasured signals raise concern | Implemented, tested |
| Result | `AnalysisResponse` with signs, quotes, recommendations, explanation, PDF | Implemented, tested |
| Shown to user | **Directly**, with no review | Changed on 28 Nov |
| History, dashboard | SQLite `cases.db`, Cases and Overview pages | Implemented, tested |
| Accounts | Optional, scrypt passwords, hashed session tokens, owner checks, rate limits, CSRF origin check | Implemented, tested |
| Roles, admin, review, feedback | **Missing** (MAPPING.md said "Not built") | Built on 28 Nov |
| Retraining | Scripts exist; `--full` overwrote the live weights and the committed results file | Made safe on 28 Nov |
| Contextual AI | **Missing** | Built on 28 Nov (local rules; Claude provider untested live) |

## Components by state, after the work of 28 November

| State | Components |
|---|---|
| Implemented and verified (tests plus a browser run) | Review gate, admin queue and decisions, pending state, published banner, roles |
| Implemented and tested | Feedback records and checks, data states, export, migrations with backup and undo, retention purge, contextual reading (local), model registry gate, candidate training mode (argument checks only), scenario regressions, dataset preparation (run once) |
| Implemented, not tested live | Claude contextual provider (tested only with stand-in clients; no credentials); candidate training run (not run: needs approval) |
| Partial | Email (pasted text only); dataset research (three new searches); ambiguous collection (blocked on scikit-learn) |
| Missing | OCR (out of the brief's core); `.eml` and header checks; a human-labelled set |
| Needs improvement | Rules-only fallback misses professional phishing (S3); "ok see you then" reads Low with the model where the brief wants Inconclusive (S7); API-key notice reads Moderate (S2) |

## Protected data, untouched

`.venv312`, `cases.db` (the running demo's; it will be copied before it is migrated), `local_data/models/*`,
`local_data/datasets/*`, the committed results files, and `docs/history/`. New data went only to `local_data/prepared/v1`
and `backend/text/evaluation/results/prepared_v1_stats.json`.
