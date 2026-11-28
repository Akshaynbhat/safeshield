# API

| Route | Does |
|---|---|
| `GET /health` | Liveness |
| `POST /api/cases/analyze` | `text`, `url` or both, optional `search_web`. Returns the AI result **at once**, with `classification` and `final_assessment` |
| `GET /api/cases` | Saved cases. `limit`, `risk_level`, `q`, `kind` (`link`, `text`, `scam`). Each has `classification` and `review_status` |
| `GET /api/cases/{id}` and `/export` | One saved case, with an administrator's published verification in `review` when there is one |
| `DELETE /api/cases/{id}` | Delete it. Its submitted text and the words of its feedback go too; the decision trail stays |
| `GET /api/cases/{id}/explanation` | What each check did, found and can't show |
| `GET /api/cases/{id}/report` and `/report.pdf` | The report |
| `GET /api/overview` | Counts for the dashboard |
| `GET /api/replay/scenarios`, `POST /api/replay/{id}/start` | Offline synthetic demo |
| `/api/auth/me`, `signup`, `login`, `logout`, `DELETE /api/auth/account` | Accounts. `me` also says `is_admin` |

`search_web` is off by default: nothing about a submission leaves the server without it. The response shapes are in
`backend/api/app/models.py`. Environment settings are in `.env.example`. A case's `/api/cases/{id}...` routes answer only
its owner (404 for anyone else), as before.

## Dedicated URL classifier in `link_analysis.url_classifier`

When a URL is analysed with models on (`TRUST_MODELS` not `off`), `link_analysis.url_classifier` carries the dedicated
classifier's reading. It is `null` when models are off.

| Field | Meaning |
|---|---|
| `status` | `complete`, or `unavailable` with a `reason` (no weights on this server, checksum mismatch, `URL_CLASSIFIER=off`) |
| `prediction` | `malicious`, `suspicious` or `benign` from the model's own lines |
| `risk_score` | Calibrated 0–1 on data where half the URLs are malicious. It isn't the chance that this link is |
| `confidence`, `level`, `evidence`, `features`, `uncertainty` | How sure, which line it crossed, the address parts that moved it, structural facts, what it can't see |
| `model_version` | For example `url-charlr-2026.11.28` |
| `counted`, `link_risk`, `note` | Whether the app counted it, the link risk it added (0.3–0.75, never Critical alone), and why not when it didn't. On popular and vetted domains and shared platforms the older model decides, and short links can't be judged |

The unified risk's `link` component takes the larger of the older risk and `link_risk`, and says so in its evidence. The
weights aren't in the repository: without them `status` is `unavailable` and the app behaves as before. Measured results
and how to rebuild them: `reports/url_pipeline/`.

## My Results and feedback (signed in)

| Route | Does |
|---|---|
| `GET /api/me/results` | The user's own results, paged, sorted and filtered on the server: `page`, `page_size` (≤ 100), `sort` (`created_at`, `risk_score`, `risk_level`, `classification`), `order`, `classification`, `risk_level`, `submission_type`, `feedback_status` (or `not_submitted`), `date_from`, `date_to`, `q` |
| `GET /api/me/analytics` | Counts and series for the user's charts: totals, classification, level, type, feedback status, submissions per day |
| `GET /api/cases/{id}/feedback` | The user's feedback on that result and its status, in plain words |
| `POST /api/cases/{id}/feedback` | `{verdict: correct or incorrect, suggested_classification?, explanation?, evidence?}`. 401 signed out, 403 on a result that isn't theirs, 409 if already given, 429 after 20 an hour. Any other field (a status, a verified label, a training flag) is ignored |
| `POST /api/cases/{id}/feedback/messages` | `{body}`: add information while the feedback is open |

Feedback never changes the prediction, the model, the rules or how any sender is judged.

## Administrator routes (admin role: 401 signed out, 403 for anyone else, checked on the server)

| Route | Does |
|---|---|
| `GET /api/admin/results` | Every user's results, paged and filtered on the server, users as a short reference (`u-…`): adds `user`, `verification_status` (`unverified` or a state), `training` (`none` or a sample state), `model_version`, `language`, `category`, `include_replays` |
| `GET /api/admin/analytics` | Cards and charts, feedback counts and decisions by day, administrator activity, training samples by day, dataset versions, verified-correction counts, the deployed model, independently measured performance, the audit chain's state |
| `GET /api/admin/user-feedback` | Feedback by `status` (repeatable; default pending and under review) and `verdict`, with flags |
| `POST /api/admin/user-feedback/{id}/start` | `PENDING_REVIEW` to `UNDER_REVIEW` |
| `POST /api/admin/user-feedback/{id}/decision` | `{action: approve, reject, uncertain or request_info, verified_classification?, verified_risk_level?, explanation}`. Approval verifies the case and writes a verified sample that still can't be trained on. 403 for your own submission or feedback |
| `POST /api/admin/user-feedback/{id}/training` | `{decision: training_approved or evaluation_locked, reason}`. Only for approved feedback, and only by an administrator other than the one who verified it |
| `POST /api/admin/user-feedback/{id}/messages` | A note on open feedback |
| `GET /api/admin/cases/{id}` | One submission: the AI result, what was submitted, model versions, every feedback, decisions, duplicates and its audit trail |
| `POST /api/admin/cases/{id}/review` | Verify a case directly, without feedback |
| `GET /api/admin/reviews` | Cases by verification state |
| `GET /api/admin/feedback`, `POST /api/admin/feedback/{id}/state` | Verified samples and their training states |
| `GET /api/admin/audit` | The audit log and whether its hash chain is intact |
| `GET /api/admin/monitoring`, `GET /api/admin/models` | Pipeline counts; the model registry |

The role is granted only from the command line: `python -m backend.api.app.auth grant-admin someone@example.com`.
Details: [SAFESHIELD_FEEDBACK_ARCHITECTURE.md](SAFESHIELD_FEEDBACK_ARCHITECTURE.md).

**Changed on 28 November 2026 for existing clients:** `overall_risk` is now the decision engine's level (it differs from
`unified_risk.level` only where Low became Inconclusive). Added fields: `classification`, `final_assessment`, `review`
(only when published), `CaseSummary.classification`. The morning's review gate, which withheld unreviewed results and
answered 409 on reports, is gone.
