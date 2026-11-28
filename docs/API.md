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
| `counted`, `link_risk`, `note` | Whether the app counted it, the link risk it added (Moderate 0.30–0.59 or High 0.60–0.79, placed by how far the score is past its line; never Critical alone), and why not when it didn't. On popular and vetted domains and shared platforms the older model decides, and short links can't be judged |

The unified risk's `link` component takes the larger of the older risk and `link_risk`, and says so in its evidence. The
weights aren't in the repository: without them `status` is `unavailable` and the app behaves as before. Measured results
and how to rebuild them: `reports/url_pipeline/`.

## Email and website HTML models (added 29 November 2026)

`POST /api/cases/analyze` takes two more optional fields. Requests without them behave as before.

| Field | What it is |
|---|---|
| `email` | A whole email as received, headers included (the text of an `.eml` file), up to 1,000,000 characters. Its subject and body also go through the scam-message checks, and its links through the link check |
| `html` | A web page's HTML source, up to 2,000,000 characters. Read statically: never rendered, run or fetched. `url` is the page's address when known |

Text whose first lines are email headers (`From:` or `Subject:` and one more) is also read by the email model.

The response gains `email_analysis` and `page_analysis`. Each is `null` unless its input was given:

| Field | Meaning |
|---|---|
| `status` | `complete`, `unavailable` (model missing, failed, or turned off) or `not_enough_text` |
| `prediction`, `level` | `phishing`/High, `suspicious`/Moderate, `not_phishing`/none |
| `risk_score` | Calibrated on the model's own validation data. A ranking, not the chance this item is phishing |
| `evidence` | Words or page parts that raised the score |
| `indicators` | Security facts from headers, links or page structure, such as a reply-to mismatch, a form posting to another domain, or a password field. Not scored |
| `subject`, `sender`, `links` / `url`, `title` | What was read |

### How they affect the risk level

Neither model is scored into the unified risk, because neither has been measured on this app's own submissions. Each is
a shown component, `email_model` or `page_model`, with `counted: false` and weight 0. When it reads Moderate or High, it
holds the result above Low, at least Inconclusive, for a person to review. It never raises the level by itself.

### Switches

`TRUST_MODELS=off` turns both off, along with the other local models. `EMAIL_CLASSIFIER=off` and `HTML_CLASSIFIER=off`
turn each off alone, and `EMAIL_CLASSIFIER_DIR` and `HTML_CLASSIFIER_DIR` point at other model folders.

The weights aren't in the repository. Without them `status` is `unavailable`. Measured results are in
`reports/email_pipeline/` and `reports/html_pipeline/`.

## AI reading of an opened link: `link_ai` (added 29 November 2026)

When a link is opened (the dashboard does this when a link is given) and the server has an OpenAI-compatible model set up,
the response includes `link_ai`. That needs `CONTEXTUAL_AI_PROVIDER=openai` and a `CONTEXTUAL_AI_API_KEY`; the default
model is NVIDIA Nemotron. In every other case `link_ai` is `null`. A bare address is never sent.

The model is given a trusted summary of what the checks found and, apart, the page's own words: the title and a masked
excerpt of the text. It is told never to follow the page's words.

| Field | Meaning |
|---|---|
| `status` | `complete`, or `unavailable` with a `reason` |
| `verdict`, `confidence` | `phishing`, `suspicious`, `legitimate` or `unclear`, after the checks below |
| `impersonated_brand`, `brand_verified` | The brand the page pretends to be. `true`: a listed brand whose official domains the link isn't on. `false`: the claim was set aside |
| `reasons` | Each tied to a piece of the evidence the model was given |
| `holds_low` | A confident warning that passed the checks |
| `note` | Why a claim or verdict was set aside |

**Checked, not trusted:**
- A brand claim on that brand's own domain is dropped.
- A warning with no evidence-backed reason is dropped.
- A "legitimate" reading never outweighs a threat-list hit or a measured High.

**How it counts:** it is the shown-only risk component `link_ai`. It can hold a result above Low, but it never sets the
score or the level. It needs measuring on labelled pages first (`python -m src.url_detection.training.measure_link_ai`).

**Switch:** `LINK_AI=off` turns it off.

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
