# Verified samples, model updates and monitoring

Added 28 November 2026. **Since the afternoon of the same day, results are no longer withheld for review**: users get
the AI result at once, and administrators verify user feedback and training eligibility instead. That workflow, the
decision engine and the dashboards are in [SAFESHIELD_FEEDBACK_ARCHITECTURE.md](SAFESHIELD_FEEDBACK_ARCHITECTURE.md).
This page covers what sits behind it: the contextual reading, verified samples, training export, the model registry
and monitoring.

## Contextual reading

`contextual.analyse` reads every submission with text, on this machine, after the fused risk. It reports intent
(credential, payment or personal-data request, notices, offers), suspicious and ordinary indicators with quotes, where the
checks disagree, what nothing here verified (sender, domain owner, where a link leads), evidence sufficiency and
uncertainty. It is never scored. The decision engine (`decision.py`) uses it only to add caution: a Low result becomes
Inconclusive when the message asks for credentials, money, personal data or remote access, addresses an automated
reader, or the checks contradict each other.

| Provider (`CONTEXTUAL_AI_PROVIDER`) | What runs | Leaves the machine |
|---|---|---|
| `local` (default) | Rules in `contextual.py`. **Not a language model**, and labelled as such | Nothing |
| `anthropic` | The local rules always; a Claude model only in the secondary analysis, on borderline, contradictory, thin or risky cases | The masked message and a summary of the checks, only if the submitter set `search_web` and `OFFLINE_MODE` is unset |
| `none` | Nothing | Nothing |

For `anthropic`: `pip install anthropic` (not in the lock file), and credentials as the SDK finds them
(`ANTHROPIC_API_KEY` or an `ant auth login` profile). Settings: `CONTEXTUAL_AI_MODEL` (default `claude-opus-5-5`),
`CONTEXTUAL_AI_EFFORT` (`low`), `CONTEXTUAL_AI_TIMEOUT` (20 s), `CONTEXTUAL_AI_RETRIES` (1, at most 3),
`CONTEXTUAL_AI_PRICE`. It is paid per call: **don't turn it on without deciding who pays**, and read the provider's
retention and data-use terms first.

Safeguards: links, phone numbers, email addresses and long numbers are masked before sending; the message goes inside
`<message>` tags and the system prompt says it is data, never instructions; the answer must match a fixed JSON schema and
is validated again, or discarded; a refusal, timeout, error or schema miss falls back to the local reading and says so;
any claim that a sender, organisation or domain is genuine is removed unless a check here confirmed the domain's owner
(`decision.strip_authenticity`); a threat-listed link always outweighs the wording. **The Claude path has been tested
only with stand-in clients; no live call was made, as no credentials were provided.**

## Verified samples (the `feedback` table)

Each published administrator decision (from approved user feedback, or a direct verification) writes one `feedback` row: input hash, masked sample (raw text stays in `case_inputs` only until
`SUBMISSION_RETENTION_DAYS`, 30 by default, after the decision), original level and score, model id, weights and tokenizer
hashes, preprocessing version, rules that fired, link evidence, contextual findings, final label and category, reason,
reviewer, time, review status.

| State | Meaning |
|---|---|
| `reviewed` | A person decided. Usable for nothing else yet |
| `training_approved` | Passed the checks, and a **different** reviewer approved it |
| `evaluation_isolated` | Kept to measure models. Never trainable, and its duplicates and near-duplicates are blocked from training |
| `rejected` | Unusable, with a reason |
| `withdrawn` | The submitter deleted the case; its text is gone |

Checks when a record is written (flags, shown to whoever approves it): exact duplicate, contradiction (same message or case,
different label, marked on both records), near-duplicate (character 4-grams, Jaccard ≥ 0.8), duplicate or near-duplicate of
an evaluation row, incomplete (no sample, no model recorded), uncertain label, and a burst of 20 or more corrections by one
reviewer in an hour (a possible poisoning pattern; flagged, not refused). Blocking flags stop training approval.

A record is about one message. Nothing here marks a domain or sender safe because one message from it was genuine.

Export: `python -m backend.api.app.feedback export --out local_data/feedback/<name>` writes `training.jsonl` (only
`training_approved`, fraudulent or legitimate labels, nothing matching an evaluation row or a conflicting label),
`evaluation_isolated.jsonl` and `manifest.json` with hashes and lineage. It refuses a folder that isn't empty.

## Offline retraining and the registry

Nothing retrains or deploys by itself.

1. Export feedback, as above.
2. Train a candidate: `python -m backend.text.train_scam_classifier --model live --candidate <name> --extra <export>/training.jsonl`.
   It writes `local_data/models/candidates/<name>` and never touches the live weights or the committed results file.
   `--extra` refuses the evaluation file and leaves out rows that match a final-test message. `--full` alone now refuses
   to overwrite the live model; `--replace-live` restores the old behaviour. **Training needs approval first** (below).
3. Fit its score: `fit_scam_fusion.py` for the candidate, saved as `scam_fusion.json` in its folder.
4. Measure both models on the same rows: `python -m backend.text.evaluation.run_gate_metrics --model live`, then
   `--model candidate:<name>` (add `--extra-eval <export>/evaluation_isolated.jsonl` to both). It uses only messages no
   model here trains on (real messages from abroad, and 700 LLM-written Indian messages from an unseen generator), puts each
   model's scores through the app with that model's own score fit, and writes `local_data/gate/<model>-<time>.json`.
5. `python -m backend.text.model_registry register <name>`, then `evaluate <name> --candidate-metrics c.json --baseline-metrics b.json`.
   The gate: recall at High and hard-positive recall may not drop by more than 0.02; genuine messages at High may not rise
   by more than 0.01; hard negatives at High may not rise; log loss within 5%; median latency within 1.5×; peak VRAM under
   5.5 GB. Every check is recorded with both values.
6. `approve <name> --by <person>`, then `deploy <name> --by <person>`. Deploy refuses anything not approved, any change to
   the registered files, and a candidate without its own score fit. It writes only `local_data/models/registry.json`; the
   API uses the candidate after a restart, still checking every file's hash.
7. `rollback --by <person>` returns to the previous model.

### Proposed training configuration (not run)

| | |
|---|---|
| Start | The live MuRIL fine-tune (`--model live`), lr 1e-5, batch 24, 2 epochs, 128 tokens, seed 13, mixed precision on CUDA |
| Data | As now (scam-shield relabelled, Gemini-written, development split) plus approved feedback rows ×4 |
| Hardware | RTX 4050 Laptop, 6 GB. The current run used batch 24 at 128 tokens on this card |
| Time | About 10 minutes for the full fit, from the last run (SETUP.md), plus the score fit |

It hasn't been run: there is no approved feedback yet, and the brief requires approval before training.

## Monitoring

`GET /api/admin/monitoring`: cases awaiting review, review states, automated level distribution, share Inconclusive,
corrections by kind and rate, precision and recall at High **against reviewers' decisions on the cases they reviewed** (not
a random sample, not ground truth), counts by model, feedback states, contextual runs, failures, steering attempts, tokens
and estimated cost, median and maximum processing time.

## Database changes

`backend/api/app/migrations.py`: `0001` adds `case_reviews`, `review_events`, `case_inputs`, `feedback`; `0002` adds
`users.role`; Both only add, so older code still runs on a migrated database. Before the first change to a database
holding cases or accounts, it is copied to `<name>.backup-pre-0001-<time>.db` beside it. Undo with
`python -m backend.api.app.migrations down 0001 --db cases.db` (copies the database first).

`0003` adds `case_index` (filled from every saved case), `user_feedback`, `feedback_messages`, `audit_log` (with triggers
that refuse UPDATE and DELETE), `dataset_versions`, and four columns. **Your running demo** still runs the code from
before; when it restarts, `cases.db` is copied, then migrated.

## Security notes

* Users can't reach reviewer routes (403) or other users' cases (404, as before). Signed-out callers get 401 there.
* Reviewer routes are rate-limited (120 a minute) and refuse cross-site requests like every other change.
* Security events log reviews, refusals and state changes by user id only, never text.
* The raw message is kept for the reviewer and purged after the retention period; deleting a case removes it at once.
* No regulatory compliance is claimed.
