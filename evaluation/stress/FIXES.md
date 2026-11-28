# Fixes after the stress campaign, 26 November 2026

Branch `fix/stress-findings`, from `eval/stress-campaign-2026-11-26`.

- **Baseline:** `results/`, unchanged.
- **After the fixes:** `results_after/`, the same scripts run with `STRESS_RESULTS_DIR=evaluation/stress/results_after`.
- **Not changed:** no model weights, no dataset, no historical result in `backend/text/evaluation/results/`, and no threshold other than the two new lines described below.

## What changed

| # | Finding (baseline ID) | Root cause | Change | Files |
|---|---|---|---|---|
| 1 | A bracket in a message gave a 500 (B20-2, B20-4) | `urlsplit` raised on a stray `[`; a Markdown link was one run of characters | Caught; `](` splits the two links | `backend/text/message.py` (`_clean_url`, `extract_urls`) |
| 2 | A media crash lost the whole case (H12) | `analyze_media` wasn't contained | A failed media check gives "media unavailable" and the text is still judged | `backend/api/app/main.py` (`_analyze_upload`, `_media_failed`) |
| 3 | Disguised words evaded rules and model, and capitals and leetspeak raised false alarms (EVAL-A perturbations, A16, A17) | Text was read as sent | `for_reading`: NFKC, invisible characters out, lookalike letters folded in mixed or all-lookalike words, `0 1 3 $` between letters in word-like tokens, spaced letters joined (four or more with spaces, three or more with dots or dashes). Used by the rules and inside the model's masking. Links are still judged as sent | `backend/text/normalise.py` (new), `scam_classifier.mask`, `scam_records.build_scam_analysis` |
| 4 | A score the "nothing asked" rule set aside read Low (A16-3) | Capped at 0.29 with nothing stopping Low | Such a score now blocks Low: Inconclusive | `backend/api/app/risk.py` (`_scam`) |
| 5 | Vague wording read High (A23, H13-c) | Wording alone over the High line | Wording alone reads High only with something to act on (`has_specifics`: a link, number, amount, code, identity document, account block, app to install). Otherwise Moderate at most | `risk._scam`, `message_evidence.has_specifics`, `models.ScamAnalysis.has_specifics` |
| 6 | Nested addresses judged by the redirector, trust 90 (B06-1, B06-2) | Only the outer host was read | An `http(s)` address in a redirect parameter is checked instead, and the app says so | `message.inner_link`, `main._message_link`, `main._note_found_link` |
| 7 | OCR that lost its spaces wasn't marked unreliable when digits split the words (C, simulated photo) | Only letter runs were measured | Two or more 16-character tokens making a third of the text also count | `message.run_together` |
| 8 | Wrong-shape platform replies read as a completed search (S08); a source that raised ended the trace (S09) | Silently read as empty; not contained | "Unexpected format" is a failure; a raising source is reported | `backend/network/sources/*.py`, `backend/network/trace.py` |
| 9 | Numeric IP spellings reached DNS (G-S7, G-S8) | Not recognised as addresses | Refused unless written as a standard dotted address | `backend/provenance/safe_http.py` |
| 10 | Provider page addresses weren't cleaned centrally (G-Q6) | Left to each provider | Cleaned again in the service | `backend/provenance/service.py` |
| 11 | One synthetic-speech detector never ran (E) | Named `motheecreator`, published as `mo-thecreator` (same revision) | Name corrected | `backend/media/audio.py`, `backend/media/README.md` |
| 12 | A repeated sentence was quoted twice (W-repeat-1) | No de-duplication | Quoted once | `scam_records._influences` |

## Not changed

| Finding | Why |
|---|---|
| The model's blind spots (job tasks, stock tips, screen sharing), dilution under 96 tokens, calibration | Need new data and retraining, and the final set is nearly spent |
| Related-media false matches and missed crops | A medium change to matching, which needs its own measurement on real screenshots |
| Generation declared in metadata or C2PA reading Moderate or Inconclusive | A policy choice for you |
| Rate limiting | Only needed for a shared server; documented in SECURITY.md |
| Whisper weights | Downloading about 970 MB needs your permission |
| Reworded coordination | A different matching method |

## Effect on the development half

The development half of the real Indian messages is historically exposed: the model was trained and tuned on it. It ran through the whole app with out-of-fold model scores, before and after. File: `results_after/dev_before_after.json`.

| | Before | After |
|---|---:|---:|
| Scams at Moderate or above (54) | 90.7% | 90.7% |
| Genuine at Moderate or above (1,679) | 11.4% | 11.4% |
| Scams at High or above | 79.6% (43) | 77.8% (42) |
| Genuine at High or above | 4.9% (83) | 4.3% (72) |
| Chat at High or above (872) | 9 | 2 |
| Chat at Low | 816 | 792: 24 became Inconclusive, from fix 4 |
| Precision at High | 34.1% | 36.8% |
| F1 at High | 0.478 | 0.500 |
| PR-AUC / Brier / ECE of the overall score | 0.663 / 0.059 / 0.136 | 0.664 / 0.058 / 0.135 |

- **What changed:** the Moderate line didn't move. At High, 11 genuine messages fewer and 1 scam fewer.
- **Choices fitted on this half:** the specifics list (fix 5) was widened on it, after the first version capped 7 real scams that name PAN, Aadhaar, KYC or a blocked account; the tests here use the widened list. The long-token line (fix 7) was chosen on it too.
- **A disclosure:** the first count for the long-token line also read the final half's texts, for statistics only, with no labels. The line was then chosen from the development half alone.
- **No locked set was read.**
- **The model's side of normalisation** can't show here, because the out-of-fold scores are fixed. On the development half, normalisation changes 24 of 1,733 texts, every change harmless ("L0tery" → "Lotery", "K.B.C" → "KBC").

## Stress tracks, before and after

Each cell is PASS / FAIL / INCONCLUSIVE or NOT IMPLEMENTED. Rows changed are listed by `python -m evaluation.stress.compare <track>`.

| Track | Before | After | What moved |
|---|---|---|---|
| A. Text | 760 / 175 / 0 | 841 / 112 / 0 | Below |
| B. URL | 90 / 6 / 0 | 94 / 2 / 0 | Nested (B06-1, B06-2) and both crashes (B20-2, B20-4) pass. B12-1 broke after the first version of fix 6 (it judged the bank in a phishing page's redirect parameter) and passes again now that the riskier address is judged |
| C. Image | 113 / 4 / 2 | 114 / 3 / 2 | The photo of a debit alert reads Inconclusive and is marked unreliable, not High |
| C. Related probe | 2 / 4 / 0 | 2 / 4 / 0 | Not addressed |
| D. Video | 19 / 2 / 5 | 19 / 2 / 5 | No change expected |
| E. Audio | 21 / 0 / 17 | 21 / 0 / 17 | Counts unchanged, but `mo-thecreator/Deepfake-audio-detection` now runs on all 15 files and flags 13 of the 15 synthetic voices; the other detector flags 2. Speech is still blocked |
| F. Network | 18 / 4 / 1 | 21 / 1 / 1 | S07 to S09 pass. S07 (an HTML reply) wasn't a real defect: `live_fetch` already refuses non-JSON, and the baseline mock bypassed it |
| G. Provenance | 56 / 3 / 0 | 59 / 0 / 0 | G-S7, G-S8 and G-Q6 pass. Private and loopback page addresses from a provider are dropped too |
| H. Fusion | 16 / 2 / 0 | 18 / 0 / 0 | The media crash (H12) and the vague message (H13-c) pass |
| I. Application | 26 / 1 / 1 | 26 / 1 / 1 | No change expected. The fallback reading Low is a design question |

### Text in detail

| Perturbation | Scams falling below Moderate, before → after | Genuine still Low or Inconclusive, before → after |
|---|---|---|
| Cyrillic lookalikes | 54.5% → **0%** | 23 → 23 of 23 |
| Zero-width characters | 16.7% → **0%** | 23 → 23 |
| Dotted letters | 15.2% → **4.4%** | 21 → 22 |
| Letters spaced across whole words | 42.4% → 42.6% | 15 → 17 |
| Adjacent letters swapped | 36.4% → 36.8% | 22 → 22 |
| Newlines | 10.6% → 10.3% | 23 → 23 |
| Leetspeak | 1.5% → 1.5% | 9 → 10 |
| Upper case | 1.5% → 1.5% | 11 → 11 |
| Emoji | 0% → 0% | 23 → 23 |

- **Suite:** 68 of 79 synthetic scams flagged (was 66), 23 of 23 genuine clear, and 9 of 10 too-little-evidence cases read Inconclusive or Moderate (was 5). Homoglyph and formatting groups are now 4 of 4.
- **Fixed:**
  - A16-3, the hidden request: 0.95 read Low, now Critical.
  - A17-3, dotted letters.
  - A23-1 to 3, vague wording: now Moderate.
  - A23-5: now Inconclusive.
  - W-repeat-1: now quoted once.
- **Still failing:**
  - Letters spaced across a whole sentence, which can't be split back into words.
  - Swapped letters.
  - Capitals and heavy leetspeak on genuine messages: capitals weren't changed, and the leetspeak rule is narrow on purpose, to leave codes alone.
  - The model's blind spots: job, investment, support and reworded scams.
  - A23-4, a vague request the model scores 0.04, reads Low.
- **Row count:** the after file has more perturbation rows (953 against 935), because two more synthetic scams are now flagged and so get perturbed.

## Performance

On this machine, the machine was much slower in the afternoon than during the baseline, so earlier timings can't be compared. With both versions run one after the other on the same 60 development messages, the baseline took 1.41 s a message and the fixed version 1.31 s. Normalisation adds no measurable time.

## Verification

Run on 26 November 2026, on this branch before committing:

| Check | Result |
|---|---|
| `pytest backend/api` | 445 passed |
| `pytest backend/text` | 295 passed |
| `pytest backend/network/tests` | 255 passed |
| `pytest backend/provenance` | 233 passed |
| `pytest backend/media/tests` (`.venv312`, which has `av`) | 578 passed. In `.venv`, 13 audio and video tests fail on `No module named 'av'`, an environment gap |
| `pytest tools` | 27 passed |
| `npm run check` in `frontend` | 63 passed, build succeeds |
| `pyright` on the changed API and text modules | 0 errors |
| `ruff` on the changed files | 13 findings, the same 13 as the committed versions of those files; none new |
