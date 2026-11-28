# SafeShield: immediate results, verified feedback, controlled improvement

Plan written 28 November 2026 before the change, then carried out. This replaces the review gate of the same day: the
detection result now reaches the user at once, and administrators verify **feedback** and **training eligibility**, never
the initial result.

## What exists and is reused

| Existing | Reused as |
|---|---|
| Detection: masking, MuRIL model, rules, link checks, `risk.build_unified_risk` | Subsystem 1, unchanged |
| `contextual.py` (local rules; optional Claude) | Part of subsystem 2: it now feeds the final assessment, cautiously |
| `cases` table (the AI prediction, saved once) | The permanent original prediction |
| `case_inputs` (raw and masked text, hash) | Submitted content, retention purge |
| Accounts, `admin` role, CSRF and rate limits | Authentication and role checks |
| `case_reviews`, `review_events` | Admin-verified decisions on a case, kept with history |
| `feedback` table and its states (`reviewed`, `training_approved`, `evaluation_isolated`) | **Verified samples**: the only route into training |
| `feedback.export`, `train_scam_classifier --candidate`, `model_registry`, `run_gate_metrics` | Offline training, independent evaluation, approval, deployment, rollback |

## What changes

1. **No gate.** Every user sees their result as soon as the pipeline ends. The withholding code goes.
2. **Decision engine** (`decision.py`): from the fused risk, the contextual reading and, when triggered, a secondary
   analysis, it gives the final classification (likely safe, suspicious, potentially fraudulent, inconclusive), score,
   level, explanation, evidence, uncertainty and a trace of every step. Contextual and secondary findings can only add
   caution (Low becomes Inconclusive); they never lower a level, as they haven't been measured. The effect on the
   development split is measured before and after.
3. **User feedback** (new `user_feedback` table): correct or incorrect, an optional suggested classification, explanation
   and evidence. Statuses `PENDING_REVIEW`, `UNDER_REVIEW`, `APPROVED`, `REJECTED`, `UNCERTAIN`, `TRAINING_APPROVED`,
   `EVALUATION_LOCKED`. Feedback never changes a saved prediction, and a user's feedback alone changes nothing. Since 29 November 2026 an administrator's approval counts for *new* checks: see "Learning from verified feedback" below.
4. **Admin verification** of feedback: approve with a verified classification (creates a verified sample, still not
   trainable), reject, mark uncertain, request information. **Training eligibility** is a separate, later decision by a
   different administrator.
5. **Abuse controls:** sign-in needed to give feedback, one feedback per user per result, rate limit, flags for
   suspicious patterns, an append-only audit log (hash-chained; updates and deletes refused by the database).
6. **Indexed results** (`case_index`) so the dashboards filter, sort, page and count on the server.
7. **Dashboards:** My Results (cards, charts, table, filters, detail with feedback) and an admin dashboard (global table,
   feedback queue, comparison of AI result, user suggestion and admin decision, actions, analytics, independently
   measured model performance, audit log).

## As built

### Subsystems

| Subsystem | Code |
|---|---|
| 1. Detection engine | `normalise.py`, `scam_classifier.py` (MuRIL), `scams.py` (rules), `links.py`, `url_model.py`, `threat_list.py`, `risk.py`. OCR: **none** in this project |
| 2. Intelligence and decision | `contextual.py` (first-pass reading), `decision.py` (secondary analysis, caution, final assessment, explanation, uncertainty, step trace) |
| 3. User interface | Check page, case page (`AssessmentPanel`, `VerifiedCorrection`, `FeedbackPanel`), **My results** (`MyResults.tsx`) |
| 4. Admin and improvement | `user_feedback.py`, `review.py`, `feedback.py` (verified samples), `audit.py`, `results.py`, `admin.py`, `Admin.tsx`; `model_registry.py`, `run_gate_metrics.py`, `train_scam_classifier.py --candidate` |

### What the decision engine does, measured

On the development split (1,733 real messages, out-of-fold scores, 28 November), against the same split without it:

| | Effect |
|---|---|
| Genuine messages moved from Low to Inconclusive | 23 of 1,679 (1.4%): 3 service notices, 5 bank alerts, 14 adverts, 1 chat |
| Scams changed | 0 of 54. The 5 scams at Low stay Low: none asked for anything the contextual rules recognise |
| Moderate-or-above and High-or-above rates | Unchanged (recall 0.91 and 0.78; false positives 11.4% and 4.3%) |

So the caution rule costs a little and, on this data, caught nothing the fused score missed. It stays because the brief asks
for the contextual reading to take part, and because Inconclusive is never shown as safe; whether to keep it is a decision
for the owner, to revisit when reviewed feedback shows what it catches.

### Statuses

| User feedback | Meaning | Can reach training |
|---|---|---|
| `PENDING_REVIEW` | Stored, untouched | No |
| `UNDER_REVIEW` | An administrator started, or asked the user for information | No |
| `APPROVED` | Verified; a verified sample exists in state `reviewed` | No |
| `REJECTED`, `UNCERTAIN` | Decided; no sample | No |
| `TRAINING_APPROVED` | A second administrator approved the sample for training | Yes, at the next export |
| `EVALUATION_LOCKED` | The sample is kept for evaluation only | Never |

Users see these as Pending administrator review, Under review, Verified, Rejected, Uncertain. They aren't told about
training decisions, and the dashboard says feedback doesn't change the result or the model.

### Abuse controls

Sign-in required; one feedback per user per result (database constraint); 20 feedback an hour per user; feedback only on
the user's own results; flags shown to administrators (`user_burst`, `mostly_incorrect`, `repeated_content`,
`coordinated`, `contradicts_strong_evidence`); administrators can't verify their own submission or feedback; training
approval needs a second administrator; every submission of feedback and every administrative action goes into
`audit_log`, whose rows the database refuses to change or delete and whose hash chain shows any tampering. No code path
reads feedback when judging a message, sender, number or domain (scenario 9's test resubmits and gets the same result).

### Schema (migration 0003, reversible, database copied first)

`case_index` (one row per case: owner and privacy-safe reference, type, classification, level, score, category, script,
model version, masked preview and search text; indexed), `user_feedback` (unique per case and user, status checked by the
database), `feedback_messages`, `audit_log` (append-only, hash-chained), `dataset_versions`; new columns
`case_reviews.final_classification`, `review_events.final_classification`, `feedback.user_feedback_id`,
`feedback.dataset_version`. Model versions live in `local_data/models/registry.json` (model_registry.py) and per case in
`case_details` (`pipeline`).

### Not done

| | Why |
|---|---|
| Image or other file submissions, OCR | The project takes typed text and links only; adding OCR is new scope |
| A live contextual language model | No credentials, and it is paid |
| Training a candidate | No training-approved samples yet, and training needs the owner's approval |
| Per-field privacy for administrators (for example, hiding text from some) | One administrator role only |


## Learning from verified feedback (29 November 2026)

An administrator's approval now takes effect on the next check, with no retraining, in two ways. Both are written in
the result's steps, and the AI's own measured score is kept in `unified_risk`.

| Step | Module | What it does | Limits |
|---|---|---|---|
| Verified memory | `verified_memory.py`, `decision.apply_verified` | The same message (spacing and capitals ignored), or a near-identical one (90% of character 4-grams the same once links, phones and numbers are masked), gets the verified level and the middle score of its band | Only `reviewed`, `training_approved` or `evaluation_isolated` samples. Matches that disagree are not applied. A verified Low never outranks a threat-listed link |
| Contextual AI | `contextual.openai_analysis`, `decision.apply_model_verdict` | An OpenAI-compatible model (NVIDIA Nemotron by default, or Groq) reads the masked message with the six closest verified samples as labelled examples, and gives a verdict, confidence and reason | Raises a level at 60% confidence, up to High. Lowers one step only at 80%, when a verified example at 0.5 similarity or more agrees, never from Critical, never below a threat-listed link. Inconclusive stays |

As administrators verify more messages, the examples the AI sees get closer to new ones, so its verdicts improve on the
go. The slower route stays: training-approved samples are exported and a new candidate model is trained, measured and
deployed through the registry.

**Not yet measured.** Run the dev-split comparison (`backend/text/evaluation/run_app_eval.py --split dev`) with the
provider on and off before relying on the AI's changes; never on the final split. The AI sees masked text only, and only
with the submitter's consent or `CONTEXTUAL_AI_OUTSIDE=always`. The free NVIDIA tier is for development, not production.
