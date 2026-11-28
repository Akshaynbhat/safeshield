# Repository audit, 26 November 2026

Branch `feat/overnight-reliability` at `7d5fd2b`. This is an inspection: no code, threshold, rule, model or locked set was changed. Every claim below was checked against the files or a run, and the run is named. What couldn't be checked is in section F.

[ARCHITECTURE.md](ARCHITECTURE.md) describes the design, [EVALUATION.md](EVALUATION.md) the figures and [IMPLEMENTATION_STATUS.md](../IMPLEMENTATION_STATUS.md) the component statuses. This file holds what the code actually does, where it disagrees with them, and the defects found.

## 1. The supplied tree against the working copy

| Check | Result |
|---|---|
| Root, branch, commit | `TrustFeed-main`, `feat/overnight-reliability`, `7d5fd2b` (26 Nov 03:03). No stash, no other worktree |
| `REPO_TREE_CLEAN.txt` (10:12 26 Nov) | 420 entries. Its 381 files are exactly the 380 tracked files plus `trustfeed.db`. None is missing, and nothing changed after it was made |
| Untracked | `REPO_TREE.txt`, `REPO_TREE_CLEAN.txt`, `REPO_TREE_SOURCE.txt` (the inventories themselves) |
| Ignored, in the repository folder | `.venv` (3.11, training and evaluation), `.venv312` (3.12, app and tests), `frontend/node_modules`, `frontend/dist`, caches, `trustfeed.db` (4.5 MB: 133 saved cases, 317 details, no accounts, newest 25 Nov) |
| Outside the repository, not in the tree | `~/.cache/trustfeed` (1.5 GB) and the Hugging Face cache (8.8 GB). See section C |
| `.env` | None. Only `.env.example` |

## Runs made for this audit

| Run | Result |
|---|---|
| `pytest backend/api` | 405 passed |
| `pytest backend/text` | First, cold run: 294 passed, 1 failed (`test_real_comparison.py::test_related_passages_score_higher_than_unrelated_ones`, a real-model similarity test). Then the whole suite once and that file 5 times: all passed. The failure's output wasn't kept, so its cause is unknown |
| `run_app_eval --split dev`, not written | Identical to the saved `dev_after` entry: every category's levels, PR-AUC 0.6629, ECE 0.1363 |
| `model_bundle.problems` on the installed model | None |
| `ruff check backend/api backend/text`, `pyright` | 1 and 19 errors. On `main`, 0 and 0 (E5) |
| Three `TestClient` probes, throwaway case store | Sections B and E |
| `tools/compat_check.py`, this branch alone (no remote) | Passed: contracts, and the media, network (253), provenance (225), API (405) and tools (27) suites. Two earlier runs that I cut off at 280 seconds left temporary worktrees, which were removed |
| Not re-run | The frontend, the final message set, the locked link sets |

## A. Inventory

| Component | Main files | Purpose | Verified this pass |
|---|---|---|---|
| API | `backend/api/app/main.py` (routes, `_store_case`), `auth.py`, `store.py` | 28 routes, accounts (optional), SQLite cases | Yes: 3 probes through `TestClient`, suites re-run |
| Overall level | `backend/api/app/risk.py` (`_build_unified_risk`, `_combine`, `_scam`, `_link`, `_media`) | The level and trust score users see | Yes, read whole and probed |
| Old level (still run) | `backend/text/analysis.py` (`analyze_text`, `analyze_url`, `fuse_risk`), `backend/api/app/fusion.py` (`disagreement_note`) | Phrase and address rules from before the model | Yes. See E1, E2 |
| Explanation | `backend/api/app/explanation.py` (`build_explanation`), `main.py:get_explanation` | The "Why it got this result" tab | Yes. See E3 |
| Message checks | `scam_records.py:build_scam_analysis`, `scam_classifier.py`, `scam_score.py`, `scams.py`, `message_evidence.py`, `message.py` | MuRIL, rules (Hindi included), fusion | Yes |
| Links | `backend/text/links.py:investigate_link`, `backend/api/app/address.py`, `url_model.py`, `link_model.py`, `host_kind.py`, `threat_list.py` | Address model, lookalikes, host kinds, feeds, live checks with consent | Yes, by reading. Live checks not run |
| OCR | `backend/media/ocr.py`, `backend/text/message.py:ocr_segments` | Screenshot text, reliability flag | Not re-run. `data/eval/ocr_conditions.json` read |
| Media | `backend/media/` (24 modules: `analyzer.py`, `panel.py`, `forensics.py`, `audio.py`, `content_credentials.py`, `phash.py`, `related.py`) | Detectors, metadata, C2PA, fingerprints | Entry points only. Outside PS-AIML-01 |
| Network | `backend/network/` (20 modules, `sources/` for Bluesky, Mastodon, Lemmy, Hacker News) | Co-sharing tests, clusters, monitors, trace | Entry points only. Outside PS-AIML-01 |
| Provenance | `backend/provenance/` (`service.py`, `providers.py`, `safe_http.py`, `cache.py`, `replay.py`) | Source search, safe HTTP, cache and replay | Entry points only |
| Dashboard | `frontend/src`: `case/CaseFile.tsx` (tabs), `VerdictCard.tsx`, `AnalysisPanels.tsx` (`RiskPanel`), `FindingsTab.tsx`, `api.js` | Verdict, components, explanation | Yes, by reading |
| Extension | `extension/` (manifest v3, `result.js` posts to `localhost:8000` without credentials) | Right-click check | By reading |
| Evaluation | `backend/text/evaluation/run_*.py` (12 scripts), `results/*.json` (22 files) | See D | Yes: dev re-run reproduced |
| Tooling | `tools/compat_check.py`, `tools/agent_sync.py`, `tools/start_demo.py`, `.github/workflows/backend-api.yml` | Checks, board, start-up, CI | Lint and types re-run. See E5 |

## B. How a message is analysed

Traced through imports and calls, for `POST /api/cases/analyze` (`main.py:853 analyze_case`). Screenshots take the same path from `main.py:881`, with OCR and speech segments added first.

| Stage | Where | What happens |
|---|---|---|
| 1. Submit | `frontend/src/api.js:81` → `main.py:analyze_case` | JSON `text`, `url`, `search_web`. Pydantic limits it to 20,000 characters and http(s) links |
| 2. Old rules | `analysis.py:133 analyze_text` | Phrase lists give `modules.text.score`. Claims are split for search |
| 3. Text channels | `main.py:858` `Segment(USER_TEXT, …)` | Typed, OCR and speech text kept apart, with OCR confidence |
| 4. Link to judge | `main.py:824 _message_link` | Submitted, or else the riskiest in the text by `address.py:address_risk` |
| 5. Old link rules | `analysis.py:214 analyze_url` | Fixed points, capped 0.75 → `modules.url.score` |
| 6. Link evidence | `main.py:335 _check_link` → `links.py:investigate_link` | Lookalikes, feeds. Redirects, age and page only with consent, in a thread with a time limit |
| 7. Message evidence | `scam_records.py:73 build_scam_analysis` | `scams.find_signs` (rules), `scam_classifier.classify` (MuRIL on masked text, in 64-token windows past 96 tokens, windows capped at 0.8), `scam_score.scam_score` (logistic over the model's logit and `strong_rule`), `nothing_asked`, `too_little`, sentence influences |
| 8. Address models | `main.py:590` → `address.py:score_address` | Host model → `model_score`. URL model by host kind → `url_model_risk` |
| 9. Level | `risk.py:449 _build_unified_risk` | Scored components: media, scam, link. Shown only: language, claims, inconsistency, cross-modal, spread. `_combine` adds only components at 0.3 or above, by noisy-OR. Critical needs one at 0.8 or two at 0.6. `blocks_low` turns Low into Inconclusive |
| 10. Explanation | `risk.py` component notes and evidence; `scam_records._influences`; `explanation.py:build_explanation` | Notes say why a score was capped. Sentences scoring 0.5 or above alone are quoted |
| 11. Saved and shown | `main.py:625` (memory and SQLite) → `CaseFile.tsx`, `VerdictCard.tsx` (`overall_risk`, scam tile), `AnalysisPanels.tsx:RiskPanel` (components), `FindingsTab.tsx` (explanation, `uncertainties`) | |

**Is any evidence counted twice in the level?** No, by reading and by probe:
- The model reads text with links, emails and phones masked (`scam_classifier.py:60 mask`), so it doesn't see the address the link component judges.
- No scam rule scores an address. Rules that need a link or number only use it as the action a threat asks for.
- Within the link component, signs, old rules and the URL model are combined by `max` (`risk.py:249-259`), not added.
- A strong rule acts three ways in the scam component: a fitted term (2.998 in log-odds), lifting the wording cap, and a floor of 0.3 (`risk.py:203-220`). That is one piece of evidence, fitted once and used as a gate. It is not added twice.

**In the trust score, yes:** see E4.

`find_signs` runs twice per message (`scam_records.py:76`, and through `scam_score` → `message_evidence.py:101 evidence`). That costs time, not correctness.

## C. Models and datasets

| Artifact | Where | Size | SHA-256 | Loaded by |
|---|---|---|---|---|
| Fine-tuned MuRIL | `~/.cache/trustfeed/models/scam-classifier-in/` (6 files) | 475 MB weights | `347ce44b…5887`. All six files match `scam_model_finetune.json` (`model_bundle.problems` returned none) | `scam_classifier.py:45 FINETUNED_DIR`, or `TEXT_SCAM_CLASSIFIER_DIR` |
| Fallback | HF cache, `rasheq/scam-shield-distilbert` @ `1bd2e0b9` | | pinned revision | `scam_classifier.py:33` when the fine-tune is missing or altered |
| Earlier fine-tune | `~/.cache/trustfeed/models/scam-classifier-in-before/` | 268 MB | `1bb3028d…ce87` | Nothing. A backup |
| Rejected Hindi OCR | `~/.cache/trustfeed/models/ocr-hindi/rec.onnx` | 9 MB | `43df175f…4cf` | Nothing. Rejected 25 Nov on measured error |
| URL model | `backend/text/url_model.npz` (tracked) | 2.0 MB | `2059bb4c…3ee8` | `url_model.py` |
| Host model | `backend/text/link_model.npz` (tracked) | 1.0 MB | `2353a6e9…7239` | `link_model.py:score_host` |
| Popular domains | `backend/text/popular_domains.txt.gz` (tracked) | 0.6 MB | | `url_model.popular_domain`, `host_kind.py` |
| Media detectors | HF cache (Nonescape, Ateeqq, haywoodsloan and others), `~/.cache/trustfeed/nonescape` | about 8 GB with the rest | pinned in `backend/media/config.py` | `backend/media/panel.py` |
| Old phishing-email model | HF cache, `cybersectony/…v2.4.1` | | pinned | Evaluation scripts only. The app doesn't load it |

| Dataset | Where | Used for |
|---|---|---|
| Real Indian messages | `~/.cache/trustfeed/datasets/indian_messages/labelled.jsonl` (876 KB, `d79cc5f2…`) built by `collect_indian_messages.py` from `indian_real/` | dev 1,733 (54 scams), final 1,691 (56 scams) |
| Labels | `backend/text/evaluation/indian_message_labels.json` (tracked: 446 hashes, s 110, g 164, p 53, x 119 left out) | One AI annotator |
| Annotation package | `~/.cache/trustfeed/annotation/reports_final.csv`, `_ai_pass2.csv` | Second, blind AI pass |
| Out-of-fold scores | `~/.cache/trustfeed/scam_folds/muril.json` (and 6 variants) | Dev figures for a model that never saw them |
| Others | `datasets/` holds scam-shield, Test B, Ridham115 (LLM-written Indian), Mitake and pirocheto URLs, OpenPhish, Tranco, `urls_real.parquet` | See [DATASETS.md](DATASETS.md) |

## D. Evaluation results

Each file was opened. "Current" means it was produced after the last change to the code it measures (the last scoring change is `55e03ca`, 02:12 26 Nov).

| File | Script | Data and labels | Current? |
|---|---|---|---|
| `app_real_eval.json` | `run_app_eval.py` (`analyze_case`, the whole app, live checks off) | Real Indian messages. Dev uses out-of-fold scores, final the app's model. `x` labels left out | Yes (`final_after` at 02:21). **Dev re-run today gave identical counts and metrics**, without writing |
| `scam_real_eval.json` | `run_scam_real_eval.py` | Same final half. Model alone and message score | Yes (`after_2026-11-26`, 02:24) |
| `scam_fusion.json` | `fit_scam_fusion.py` | Dev, LLM-written and abroad messages, grouped folds | Yes. It holds the fitted weights the app reads (`scam_score.py:62`) |
| `locked_tests.json` | `run_locked_tests.py` | Test B (400 LLM-written, 6 rows left out as seen) and link sets | Yes (`after_2026-11-26`) |
| `url_real_eval.json` | `run_url_real_eval.py` | Common Crawl and PhreshPhish genuine, feeds phishing, domain buckets 7 to 9 | Yes (`after_short_codes_2026-11-26`) |
| `url_model_train.json`, `url_popular_calibration.json` | `train_url_model.py` | Buckets 0 to 6 | Yes (25 Nov) |
| `scam_model_finetune.json`, `scam_model_choice.json` | `train_scam_classifier.py` | Training record, file hashes, model choice | Yes |
| `scam_model_cost.json` | `run_model_cost.py` | Processor only | Yes |
| `annotation.json` | `annotation.py` | Two AI passes | Yes |
| `scam_crossval.json` | `run_scam_crossval.py` | Leave-one-generator-out, 24 Nov | Development record. Says so |
| `scam_model_eval.json` | `run_scam_model_eval.py` | 23 Nov, old models | Superseded. Still read for the fallback model's Platt fit (`scam_classifier.py:183`), which only the evaluation scripts use |
| `scam_eval_dev.json`, `scam_eval_test.json` | `run_scam_eval.py` | 23 Nov: hand-written examples, old phishing model, rules | Superseded, and its caveats say the test split isn't independent. **Still cited by the app** (E6) |
| `link_eval_test.json` | `run_link_eval.py` | 6 Nov: 34 hand-written addresses, 18 of 18 caught | Superseded, not held out. **Still cited by the app** (E6) |
| `link_eval_feed.json`, `link_model_eval.json`, `link_model_train.json` | `run_link_feed_eval.py`, `run_link_model_eval.py`, `train_link_model.py` | 6 Nov, OpenPhish against 50 famous sites | Old, easy sets. Say so |
| `url_eval_independent.json` | `run_url_eval.py` | pirocheto test, 23 to 25 Nov | **The script no longer runs** (E7). The file describes the link check before `ba5af9a` |

Historical entries are kept in each file under their labels. None was rewritten.

## E. Defects found

| # | Defect | Where | Evidence | Effect |
|---|---|---|---|---|
| E1 | The "checks disagree" note compares the **old** phrase and address rules, not the components that decide | `main.py:466-485` (`fuse_risk` → `disagreement_note`) | Probe: a Critical scam (model 0.999) and a High one were told "the link check suggests high risk while the text check suggests low. The overall level follows the stronger signal". The text check that said low is the phrase list (score 0.00) | Misleading, in the uncertainties on the Findings tab and in both reports |
| E2 | The uncertainty "Text and URL scores are deterministic heuristics, not calibrated probabilities" is added to every text or link case | `main.py:484` | Every probe, including cases scored by the fine-tuned model | Stale since the model went in |
| E3 | The explanation tab has no entry for the message model. It lists "Text language rules", with the old score | `explanation.py:84-100`, `_rule_check`, `_refutes` | Probe: a Critical OTP scam (model 0.96) shows "1 pattern(s) matched, score 0.00 out of 1". A High reward-points scam shows "Text language rules matched nothing" under Found nothing | Contradicts the verdict card and the risk panel, which do show the model |
| E4 | One link lowers the trust score twice: through the link component, and again by the host model's score | `risk.py:471-478` (`_MODEL_WEIGHTS`), `address.py:84` | By reading. `model_score` is always set when trust models are on | The trust marker on the verdict card reads lower than its own rule. The level isn't affected |
| E5 | This branch fails the repository's own lint and type checks. `main` passes both | `.github/workflows/backend-api.yml` steps; 19 pyright errors in 7 files, ruff ISC004 at `scam_records.py:45` | `pyright`: 19 errors here, 0 on `main` (`b9f6069`, in a temporary worktree). `ruff`: 1 here, 0 on `main` | CI would fail. My earlier report called one of these errors pre-existing. That was wrong |
| E6 | Components cite superseded results files | `risk.py:38-39` (`SCAM_RESULTS`, `LINK_RESULTS`), `scam_records.py:36`, `links.py:55` | The risk panel shows "Measured in …link_eval_test.json" (18 of 18 hand-written, not held out). The link score mostly comes from the URL model, measured in `url_real_eval.json` | Points a reader at the weakest, most flattering evidence |
| E7 | `run_url_eval.py` can't run: it patches `risk.popular_domain`, removed in `ba5af9a` | `run_url_eval.py:67-73` | pyright, and `git log -S` | Its result can't be reproduced |
| E8 | Every case is kept in a process dictionary as well as SQLite, with no limit | `main.py:236`, `:625` | By reading. The comment above it says storage is "non-persistent", which is no longer true | Memory grows with use on a long-running server. Not measured |
| E9 | The overall level and summary computed by the old rules are thrown away | `main.py:471-480`, overwritten at `:581-582` | By reading | Dead code that hides E1's source |
| E10 | `text_model_score` is never passed, so half of `_MODEL_WEIGHTS` and its comment are dead | `risk.py:461`, `:473` | grep: no caller | |
| E11 | "A strong warning sign was found" also means two weak ones | `message_evidence.py:105`, `risk.py:203` | By reading | Wording only |
| E12 | `google-generativeai` is listed twice | `backend/api/requirements.txt` | By reading | None |

### Fixes, later on 26 November

All twelve were fixed on this branch, without changing a threshold, a rule, a model or a results file. Each has a regression test, and each test was run against the unfixed code, where it failed for the defect it names.

| # | Root cause | Correction | Before → after | Test |
|---|---|---|---|---|
| E1 | `main.py` built the disagreement note from `analysis.fuse_risk`, the phrase list and address rules | `risk.component_levels` gives the level of each scored component. The note compares those | "the link check suggests high risk while the text check suggests low" on a Critical scam → no note. A real split names "the scam message checks" and "the link checks" | `test_explanation_consistency.py` (first two) |
| E2 | A fixed sentence from before the model | `risk.scoring_note` says what produced each score: model and rules, or rules only | "deterministic heuristics" on every case → "The message score combines a trained model with fixed rules…", or "…fixed rules only…" | `test_uncertainties_say_what_produced_the_scores` |
| E3 | `explanation.build_explanation` predates `scam_analysis`. The PDF's score breakdown (`judge_report._score_blocks`) recomputed the combining rule of before 25 November | New `text.scam` check, first, with its benchmark read from the results file. `text.rules` is the phrase list, "shown, not scored". Supports and Found nothing use the scored components. The PDF uses `risk._combine` | "score 0.00 out of 1" on a Critical scam → "Scored 99.7 out of 100, from the fine-tuned model and the rules". PDF "1 - 0.1865 = 0.814 … unexplained" → "0.790 by the formula above" | Four tests in the same file. `lib.test.ts` for the new `summary` |
| E4 | The host model lowered trust after the URL model replaced it in the link score, or after it had raised the link score itself | `risk._host_model_for_trust`: it counts only where it is in no score | Trust rose on 78 of 81 development addresses, by 5.3 points on average and 17 at most. Levels can't change | `test_one_link_lowers_trust_once` |
| E5 | Typing slips in training and evaluation scripts, and library stubs that reject valid arguments | Typed fixes, and an ignore with the reason where a stub is wrong. No output changes | pyright 19 → 0, ruff 1 → 0, as on `main` | The checks themselves |
| E6 | Constants never updated after the model and URL model went in | Scam: `app_real_eval.json`, the fallback `scam_real_eval.json`, rules alone named as hand-written only. Link: `url_real_eval.json`, or none without the URL model | `link_eval_test.json` (18 of 18 hand-written) → `url_real_eval.json` | `test_components_cite_…`, `test_rules_only_…` |
| E7 | `ba5af9a` removed `risk.popular_domain` and moved the URL model's risk into `address.py` | `deployed()` makes the API's own calls. `--write` needs `--label` and adds a run, keeping the saved ones | AttributeError → runs. All 81 development addresses score as in the API, and two runs agree | Checked by script. The test set wasn't read |
| E8 | A plain dictionary | `store.RecentCases`, at most `CASES_IN_MEMORY` (256) | Every case for the server's life → the latest 256. Older ones open from SQLite | Two tests in `test_history_replay.py` |
| E9 | Left after unified scoring | Removed | | Suites |
| E10 | No caller passes `text_model_score` | Removed | | Suites |
| E11 | The label didn't say two weak signs count | Labels and notes say so | | `test_two_weak_signs_are_named_as_such` |
| E12 | Listed twice | One line | | |

The development half of the real messages, run through the whole app after the fixes and not written, gave the same levels and metrics as before them.

Seen once and not reproduced: the first message after a cold start was scored by rules only (0.7, marked "Rules only, as the scam-message model did not run"). The second run loaded the model in 6.9 s. The cause wasn't recorded. A load beyond the 20-second limit (`scam_classifier.py:42`) would explain it. The app said so on screen, so the fallback wasn't silent.

Not defects, but worth knowing:
- Phrase-list hits ("urgent", "act now") are shown and not scored, yet they stop a result reading Low. In the probes, a genuine Flipkart delivery and a genuine HDFC OTP message read Inconclusive for that reason alone. On dev, 109 of 631 adverts and 29 of 872 chats read Inconclusive. Why each one did wasn't broken down.
- The explanation tab and the verdict card are built from different fields, which is how E3 went unseen.

## F. What can't be verified here

- Media, network and provenance detection quality: their benchmark images and replay data aren't all on this machine, and they are outside PS-AIML-01.
- Live link checks (redirects, domain age, page), and threat feeds against current phishing: they need the network, and this pass stayed offline.
- Any figure from before 23 November quoted in `TrustFeed_ULTRA_AUDIT.md` or the lane documents.
- Whether the app runs on a second computer, on Linux, or under the CI image (Python 3.11).
- Human agreement with the labels.
- Anything about other people's branches or pull requests: there is no remote configured, so none could be fetched.

## Legacy coordination artifacts

| Artifact | Still relevant? |
|---|---|
| `CLAUDE.md` (repository) | Partly. Its lane, status-file and no-review rules describe four people. Its honesty, secrets and branch rules still hold |
| `C:\Users\<you>\Downloads\CLAUDE.md` (outside the repository, "TruthTrace AI") | No. It is loaded into every session started here and asks for Issues, cross-lane reviews and blocked merges that no longer exist |
| `AGENT_COORDINATION.md`, `TASK_BOARD.md`, `COLLABORATION.md`, `GITHUB_WORKFLOW.md` | The problem statement and source-of-truth table in `AGENT_COORDINATION.md` are still used. Lanes, owners and review rules aren't |
| `agent-status/*.md`, `tools/agent_sync.py`, the session-start hook in `.claude/settings.json` | No. Three files date from 5 to 23 November. `bhuvan.md` names a branch and a pull request that no longer apply. The hook runs a `git fetch` that fails at every start |
| `TrustFeed_ULTRA_AUDIT.md` (23 Nov) | Historical. Many of its findings were acted on, so it shouldn't be read as the current state |
| `trustfeed_master_context_execution_blueprint.md` | Background only |
| `tools/compat_check.py` | Yes. It checks the API's routes and contracts |

None was deleted or edited.
