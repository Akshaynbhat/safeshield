# API

| Route | Does |
|---|---|
| `GET /health` | Liveness |
| `POST /api/cases/analyze` | `text`, `url` or both, optional `search_web`. Returns the case, as the caller may see it (below) |
| `GET /api/cases` | Saved cases. `limit`, `risk_level`, `q`, `kind` (`link`, `text`, `scam`). Each has `review_status` |
| `GET /api/cases/{id}` and `/export` | One saved case, as the caller may see it |
| `DELETE /api/cases/{id}` | Delete it. Its submitted text goes too, and its feedback record is withdrawn |
| `GET /api/cases/{id}/explanation` | What each check did, found and can't show. **409 `awaiting_review`** until reviewed |
| `GET /api/cases/{id}/report` and `/report.pdf` | The report. **409 `awaiting_review`** until reviewed |
| `GET /api/overview` | Counts for the dashboard, from what the caller may see, plus `awaiting_review` |
| `GET /api/replay/scenarios`, `POST /api/replay/{id}/start` | Offline synthetic demo |
| `/api/auth/me`, `signup`, `login`, `logout`, `DELETE /api/auth/account` | Accounts. `me` now also says `is_admin` |

`search_web` is off by default: nothing about a submission leaves the server without it. The response shapes are in
`backend/api/app/models.py`. Environment settings are in `.env.example`.

## Mandatory review (since 28 November 2026)

No automated result is shown to its submitter as a verdict until a reviewer has decided. Every case carries `review`:

| `review.status` | Submitter sees | In the queue |
|---|---|---|
| `pending` | `overall_risk` `inconclusive`, a waiting message, general advice and the links found in their own text. No score, finding, `scam_analysis`, `link_analysis`, `unified_risk` or `contextual_analysis` | Yes |
| `needs_evidence` | The same, with the reviewer's note | Yes |
| `approved` | The full analysis. `overall_risk` is the reviewer's level | No |
| `corrected` | The full analysis, with `overall_risk` the reviewer's level and `review.original_risk` the automated one | No |
| `uncertain` | The full analysis, `overall_risk` `inconclusive` | No |

Reviewers (accounts with the admin role) see every case in full, with `contextual_analysis`. The automated result is stored
once and never changed.

**Changed for existing clients:** a non-reviewer now gets `overall_risk` `inconclusive` and null analysis fields for an
unreviewed case, including from `POST /api/cases/analyze`. The browser extension reads that as "We can't tell".
`AnalysisResponse` gained `review` and `contextual_analysis`; `CaseSummary` gained `review_status`; `AccountState` gained
`is_admin`. All additions are optional fields.

## Reviewer routes (admin role only: 401 signed out, 403 for anyone else)

| Route | Does |
|---|---|
| `GET /api/admin/reviews` | The queue, oldest first. `status` (repeatable; default `pending` and `needs_evidence`), `risk_level`, `limit`, `offset`. Each row counts its `duplicates` |
| `GET /api/admin/cases/{id}` | The whole case, what was submitted (raw text until purged, masked text, hash), model versions, decision history, duplicate cases, `submitted_by_you` |
| `POST /api/admin/cases/{id}/review` | `{action, final_risk?, reason?, category?, note_to_user?, expected_version?}`. `action` is `approve`, `correct`, `uncertain` or `request_evidence`. A reason is required except to approve. 403 for your own submission, 409 if `expected_version` is stale, 422 for an inconsistent decision |
| `GET /api/admin/feedback` | Feedback records. `state`, `limit`, `offset` |
| `POST /api/admin/feedback/{id}/state` | `{state, reason}`: `training_approved`, `evaluation_isolated`, `rejected`, or back to `reviewed` from `rejected` |
| `GET /api/admin/monitoring` | Queue size, decisions, correction rates, reviewed precision and recall at High, per-model counts, contextual-reading failures and cost, processing time |
| `GET /api/admin/models` | The model registry: active model, candidates, deployment history |

The role is granted only from the command line: `python -m backend.api.app.auth grant-admin someone@example.com`.
Details: [REVIEW_AND_FEEDBACK.md](REVIEW_AND_FEEDBACK.md).
