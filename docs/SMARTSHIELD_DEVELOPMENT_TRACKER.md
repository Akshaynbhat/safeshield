# SmartShield development tracker

Statuses: NOT STARTED, IN PROGRESS, BLOCKED, IMPLEMENTED, TESTED, VERIFIED (tests plus a run of the real app).
Last updated 28 November 2026. Nothing is committed: the owner commits.

| ID | Task | Status | Files | Evidence | Outstanding |
|---|---|---|---|---|---|
| A1 | Problem-statement compliance audit | TESTED | `docs/PROBLEM_STATEMENT_COMPLIANCE.md` | Each row names its test | Three-name wording; email |
| A2 | Current-state audit | VERIFIED | `docs/SMARTSHIELD_CURRENT_STATE_AUDIT.md` | Baseline 648 tests, 42 frontend, live-model scenario run | |
| A3 | Three category names (Safe / Suspicious / Potentially Fraudulent) | NOT STARTED | | | Wording decision |
| A4 | Email input (`.eml`, headers) | NOT STARTED | | | Needs a labelled email set |
| B1 | ML and rule audit | TESTED | `docs/ML_AND_RULE_AUDIT.md` | Dev-split baseline re-run; scenarios | Final split not re-run (by rule) |
| B2 | Dataset research | IN PROGRESS | `docs/DATASET_ENGINEERING.md` | Three searches, 11 candidates | Licences unread; downloads need approval |
| B2.1–2.3 | Hard negatives, hard positives, splits, dedup, contamination | TESTED | `backend/text/prepare_datasets.py`, `prepared_v1_stats.json` | Run once: 352 / 43 / 1,397 / 336 | No unit tests for the script |
| B2.x | Ambiguous collection | BLOCKED | same | | Needs `scikit-learn` from `requirements-eval.txt` |
| B3 | Candidate model training | BLOCKED | `train_scam_classifier.py --candidate` | Argument guard only | Approval to train; approved feedback rows |
| B4 | Contextual reading, local provider | VERIFIED | `contextual.py` | `test_review.py`, `test_scenarios.py`, browser run | Not measured on labelled data, so never scored |
| B4 | Contextual reading, Claude provider | IMPLEMENTED | `contextual.py` | Stand-in client tests: failure, schema miss, consent, offline | No credentials; no live call; paid use needs approval |
| B5 | Unified risk | TESTED | `risk.py` unchanged | Scenarios S1–S7 | S7 reads Low with the model (decision below) |
| B6 | Mandatory review, roles, queue, decisions | VERIFIED | `review.py`, `admin.py`, `main.py`, `Review.tsx`, `ReviewNotice.tsx` | 23 API tests, 2 frontend tests, browser run | |
| B7 | Feedback records, states, checks | TESTED | `feedback.py` | `test_review.py` | |
| B8 | Export, candidate training mode, registry, gate, deploy, rollback | TESTED | `feedback.py`, `model_registry.py`, `scam_classifier.py`, `scam_score.py` | `test_model_registry.py` (5), `test_gate_metrics.py` (5), export test, live model measured | No real candidate yet |
| B9 | Monitoring | TESTED | `admin.build_monitoring`, Review page tiles | `test_review.py`, browser run | Model latency and memory per request not recorded |
| S1 | Migrations with backup and undo | TESTED | `migrations.py` | `test_migrations_back_up_…` | Running demo's `cases.db` migrates on its next start |
| S2 | Raw text retention purge | TESTED | `review.purge_raw` | `test_raw_text_is_purged_…` | |
| S3 | Evaluation scripts read automated results again | TESTED | `run_app_eval.py` and four others, `review.evaluation_run` | Dev baseline re-run | |
| D1 | Documentation | IMPLEMENTED | `docs/API.md`, `REVIEW_AND_FEEDBACK.md`, `DATASET_ENGINEERING.md`, README, SETUP, MAPPING, `.env.example` | | |

## Decisions needed from the owner

1. **S7:** with the model, "ok see you then" reads Low; the directive wants insufficient evidence to stay Inconclusive.
   Changing that changes the level of most real chats (872 in development) and needs measuring first.
2. **Training:** approve the candidate configuration in REVIEW_AND_FEEDBACK.md, once there are approved feedback rows.
3. **Claude contextual provider:** whether to use it, who pays, and its data terms.
4. **Downloads:** which candidate datasets to fetch, after reading their licences.
5. **scikit-learn:** install `requirements-eval.txt` into `.venv312` to build the ambiguous collection.
6. **Withholding warnings:** the brief's rule hides a Critical warning until review. The general advice softens it; a
   reviewer on call keeps the delay short.

## 28 November, afternoon: immediate results and verified feedback (SafeShield brief)

The morning's review gate (B6) was **reversed on purpose**: results now reach users at once, and administrators verify
feedback and training eligibility. Details: [SAFESHIELD_FEEDBACK_ARCHITECTURE.md](SAFESHIELD_FEEDBACK_ARCHITECTURE.md).

| ID | Task | Status | Evidence |
|---|---|---|---|
| C1 | Decision engine: contextual reading, conditional secondary analysis, final assessment, classification | VERIFIED | `test_review.py`, scenarios 8/8 with the live model, dev-split effect measured (23 genuine Low→Inconclusive, 0 scams changed) |
| C2 | Immediate results; gate removed | VERIFIED | Scenario 1 test; browser run |
| C3 | User feedback with suggestion, explanation, evidence, information requests | VERIFIED | Scenarios 2, 3; browser run |
| C4 | Admin verification: start, approve, reject, uncertain, request information | VERIFIED (approve: tests only) | Scenarios 4–6; reject done in the browser |
| C5 | Separate training eligibility, second administrator, evaluation lock | TESTED | Scenarios 7, 8; export test |
| C6 | Abuse controls, append-only hash-chained audit log | TESTED | Scenario 9, rate-limit and tampering tests |
| C7 | Results index, server-side paging, filters, sorting, analytics | TESTED | Dashboard tests; browser run |
| C8 | My Results and admin dashboards, charts from analytics endpoints | VERIFIED | 48 frontend tests; browser run |
| C9 | Independent performance panel (held-out gate file, final split of 25 Nov) | TESTED | Admin analytics test; live model re-measured |
| C10 | Dataset versions recorded on export | TESTED | Scenario 8 test |
| C11 | Candidate model passes evaluation before deployment (scenario 10) | TESTED | `test_model_registry.py`; no real candidate trained |
| C12 | Image or other file submissions, OCR | NOT STARTED | Out of this project's scope |
