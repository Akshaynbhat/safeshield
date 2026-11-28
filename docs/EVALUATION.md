# Evaluation

> Carried over from TrustFeed unchanged. Every figure describes TrustFeed code, mostly commit `55e03ca`, not this project's code. The screenshot section describes a feature that is not here.

Every figure is in `backend/text/evaluation/results` or `data/eval`, with the script that made it. Final figures are from 26 November 2026.

## Rules

1. **Training, development and final data are kept apart** by near-duplicate group (messages) and registered domain (links).
2. Development scores come from models that never saw the message (three folds, `train_scam_classifier --folds 3`).
3. Choices are made on development data by a rule stated first: the lowest mean held-out log loss over real, LLM-written and foreign messages.
4. Final sets only judge. **How often they were read is stated:** messages once "before" and once "after" on 25 November, and once "after" on 26 November with one re-run of the earlier version. Links once before and three times after. Nothing was changed after the last reading **until `c09f088`** (26 November, afternoon), which changed scoring. See the next section.
5. Earlier results stay in the files.

## Which code each figure describes

Added 26 November 2026, evening. **The figures below were measured on earlier code than the current `HEAD`. They were not re-measured, by decision: the final sets have already been read several times, and reading them again to describe newer code would spend them further.** No replacement figure is given.

| Figure | Evaluation type | Dataset | Run (UTC) | Code: latest commit before the run | File and key |
|---|---|---|---|---|---|
| Messages, final, "after" (the 91% Moderate+ and 80% High+ below) | Whole app, levels a person sees, model scores live | Final half of the real Indian messages, 1,691 (56 scams) | 2026-11-25 20:51 | `55e03ca`. Results committed in `8349b18` | `backend/text/evaluation/results/app_real_eval.json`, `final_after` |
| Messages, final, "before" | Same | Same | 2026-11-25 20:46 | Stated as `cb7936a` (run from that version) | same file, `final_before` |
| Messages, development | Whole app, development half, scores from models that never saw each message | Development half, 1,733 (54 scams) | 2026-11-25 17:23 to 20:42 | `4055b8b` to `f0ab53c` | same file, `before` to `dev_after` |
| Message score alone, Test B | Model and score, LLM-written English | Test B, 394 | 2026-11-25 15:29 to 20:54 | `7c63c21` to `55e03ca` | `scam_real_eval.json` |
| Links | Address only, domains never seen | Locked link split | 2026-11-25 15:04 / 15:33 / 20:57 | `5096837` / `7c63c21` / `55e03ca` | `url_real_eval.json`, `before` / `after` / `after_short_codes_2026-11-26` |
| Screenshots | OCR then message checks, drawn pictures | Synthetic, `ocr_conditions.py` | 2026-11-25 | about `d48fd45` | `data/eval/ocr_conditions.json` |
| Stress tracks | Synthetic and adversarial | `evaluation/stress` | 2026-11-26 | `f5dd162` (baseline), `c09f088` (after fixes), `5ca1b87` (image, related media) | `evaluation/stress/results*/` |

**What changed after the message and link figures.**
- **`b9e7f80`:** explanation, trust score and evidence citations. Its report says levels can't change; that wasn't re-measured on final data.
- **`c09f088` changed scoring:**
  - text normalisation before the rules and the model;
  - wording alone reads High only with something specific to act on;
  - a score set aside by "nothing asked" can't read Low;
  - redirects are unwrapped;
  - run-together OCR with digits is marked unreliable.
  - Its effect was measured on the development half only (`evaluation/stress/results_after/dev_before_after.json`): Moderate+ unchanged; High+ 43 → 42 scams, 83 → 72 genuine.
  - The effect of normalisation on the model alone is in `backend/text/evaluation/results/normalisation_effect.json`.
- **Uncommitted changes of 26 November, evening:** the image detector no longer counts towards the level for any upload. A screenshot of a message is judged by its words; any other picture flagged by the detector reads Inconclusive instead of up to High. Typed messages and links are not affected.

**So the 91% Moderate+ and 80% High+ for scams, and every other final-set figure here, describe `55e03ca`, not the current `HEAD`. The current code's final-set performance is unmeasured.**

## Normalisation and the model (development data only)

`c09f088` put `normalise.for_reading` inside the model's masking, although the model was trained without it. How it was measured:
- **Method:** `run_normalisation_effect.py` scores each text twice with the same deployed model, with and without that step, and compares the rules the same way.
- **Run:** 26 November 2026, 16:34 UTC.
- **Results file:** `backend/text/evaluation/results/normalisation_effect.json`.
- **Data:** no final-set message was read. Raw model scores at 0.5, not app levels.

| Set | Texts changed | Model: scam recall / genuine flagged / ROC-AUC, without → with | Texts crossing 0.5 | Rules: scams with a strong sign, without → with |
|---|---:|---|---:|---|
| LLM-written, unseen generator, 700 (357 scams), never trained on | 51, one hyphen character for another | 73.4% / 10.8% / 0.890, unchanged | 0 | 30.5%, unchanged |
| Abroad, 1,285 (822 scams), never trained on | 26 | 87.1% / 2.2% / 0.961, unchanged; mean change 0.012, at most 0.21 | 0 | unchanged |
| Real Indian development half, 1,733 (54 scams). **Trained on**, so size of change only | 24 | unchanged; at most 0.018 | 0 | unchanged |
| The first set disguised: lookalike letters | 685 | 16.5% / 4.7% / 0.583 → 73.4% / 10.8% / 0.890 | Scams 214 up, 11 down. Genuine 31 up, 10 down | 3.6% → 30.5% |
| zero-width characters | 700 | unchanged: the model already ignored them | 0 | 1.1% → 30.5% |
| dotted letters | 658 | 60.8% / 30.9% / 0.721 → 75.6% / 16.0% / 0.879 | Scams 71 up, 18 down. Genuine 12 up, 63 down | 7.8% → 28.6% |
| letters spaced across words | 677 | 82.6% / 77.6% / 0.536 → 77.6% / 54.8% / 0.676. Fewer false alarms, also fewer scams | Scams 23 up, 41 down. Genuine 8 up, 86 down | about 1%, unchanged |
| leetspeak | 568 | 89.1% / 70.9% / 0.609 → 87.7% / 62.7% / 0.678 | Scams 6 up, 11 down. Genuine 10 up, 38 down | 5.9% → 13.2% |
| upper case, swapped letters, emoji, newlines | 51 | unchanged (not targeted) | 0 | unchanged |

**What this shows:**
- **No measurable change on undisguised text** in the two held-out sets.
- **Model gains:** recovered under lookalike letters and dotted letters.
- **Rule-only gains:** zero-width characters, where the model was unaffected already.
- **Spaced letters and leetspeak:** remain weak for the model either way.

**What it doesn't show:**
- How often real scams are disguised.
- Anything on the real Indian half beyond the size of the change, because the model was trained on it.
- **Some bias:** the disguises are synthetic, of the kinds normalisation was designed against, on other texts.

## Messages, as a person sees them

`run_app_eval.py --split final`: 1,691 real Indian messages with unseen wording, through the whole app, live checks off. Before is commit `cb7936a`.

| | Before | After |
|---|---:|---:|
| **Moderate or above** | | |
| Scams (56) | 89% | **91%** [81 to 96] |
| Service (73) | **27%** | 30% [21 to 41] |
| Bank alerts (106) | **1%** | 3% [1 to 8] |
| Adverts (597) | 31% | **17%** [14 to 20] |
| Chat (859) | 5.7% | **4.4%** [3 to 6] |
| Genuine, all (1,635) | 15.6% | **10.1%** |
| **High or Critical** | | |
| Scams | **88%** | 80% [68 to 89] |
| Service | 16% | **10%** [5 to 19] |
| Bank alerts | 1% | 1% |
| Adverts | 15% | **6%** [5 to 9] |
| Chat | 4.0% | **2.0%** |
| Genuine, all | 8.4% | **3.9%** |
| Precision at this mix (3% scams): Moderate+ / High+ | 16% / 26% | **24% / 42%** |
| F1: Moderate+ / High+ | 0.28 / 0.40 | **0.38 / 0.55** |
| PR-AUC / Brier / calibration error of the overall score | 0.46 / 0.078 / 0.17 | **0.64 / 0.052 / 0.13** |
| Adverts that read Critical | 10 | **2** |

Confusion at High+, after: 45 scams flagged, 11 not, 63 genuine flagged, 1,572 not. At Moderate+: 51, 5, 165, 1,470.

| After, by | Moderate+ | High+ |
|---|---:|---:|
| Scams in Devanagari (8) / Latin (48) | 88% / 92% | 75% / 81% |
| **Genuine in Devanagari (19)** / Latin (1,611) | **53%** / 9.6% | 11% / 3.8% |
| Scams: banking (12), government (3) | 100% | 92%, 100% |
| Scams: "others" (17), spam (11) | 94%, 91% | 88%, 82% |
| **Scams: telecom (6)** | **50%** | **33%** |
| Genuine: IMC reports (87) / IIIT-Delhi 2011 (800) / junioralive (584) / one inbox (58) | 31% / 9% / 8% / 26% | 8% / 3% / 4% / 7% |

By collection period: not possible, as IMC 2025 gives no date per message.

**Message score alone:** PR-AUC 0.717 against 0.730 for the model without it (it was 0.51 against 0.73). Scam against service and alerts: 0.92.

**Unclear reports, left out of the figures above.** A blind second AI pass called 14 of them scams: 4 read Low, 1 Inconclusive, 4 Moderate, 5 High. Over all 68 reports it calls scams, 58 (85%) are flagged and 9 read Low. So 91% is optimistic.

**Agreement of the two AI passes:** 82% the same label, kappa 0.75 over all labels and 0.985 on scam or not where both were clear (147 rows). Same kind of annotator twice, so it shows consistency and **not** correctness.

## International English (LLM-written, Test B, 394) and the hand-written set (120)

| | Before 25 Nov | 25 Nov | 26 Nov |
|---|---:|---:|---:|
| Test B recall / false alarms | **88%** / **4.0%** | 74% / 7.6% | 78% / 8.6% |
| Test B PR-AUC / calibration error | **0.976** / | 0.925 / | 0.917 / 0.067 |
| Hand-written recall / false alarms (same author as the rules) | 93% / 10% | 87% / 10% | **100%** / 12% |

**Still worse than the old model on Test B.** Four epochs instead of two were tried over all folds: ranking slightly better everywhere (real 0.635 against 0.607, foreign 0.997 against 0.996), log loss worse (0.293 against 0.282), so two were kept.

## Links, address only, domains never seen

| Scored High | 25 Nov | 26 Nov |
|---|---:|---:|
| Genuine login and payment pages / front / other | 0.4% / 0.4% / 0.4% | 0.4% / 0.4% / 0.4% |
| Genuine on popular / vetted domains | 0.2% / 0% | 0.2% / 0% |
| PhishTank since June 2026 | **72%** | 71% (2% more can't be judged) |
| `.in` phishing | 60% | 60% (1% more can't be judged) |
| Phishing: login paths / other / bare domain | 80% / 76% / 61% | 80% / 76% / 61% |
| Outside collections: genuine / phishing (groups over 50) | 0.7 to 1.5% / 39 to 79% | 0.7 to 1.4% / 39 to 79% |
| OpenPhish 300 (mostly shared platforms): Low / Moderate / High | 72 / 198 / 30 | **94** / 174 / 29 |

The OpenPhish loss is deliberate and real: "no HTTPS" plus "login word" no longer scores by itself, as it flagged 3.5% of genuine login pages.

## Screenshots

`ocr_conditions.py`, drawn and damaged pictures, 20 scams and 20 genuine per row, all SYNTHETIC. From `data/eval/ocr_conditions.json`. "Simulated photo" isn't a photo: **photos of screens are untested and unclaimed.**

| Picture | Characters wrong | Scams: flagged / Inconclusive / **Low** | Genuine: High+ / Inconclusive / Low |
|---|---:|---:|---:|
| English, clean | 0% | 20 / 0 / **0** | 1 / 0 / 16 |
| Hindi, clean | 70% | 2 / 18 / **0** | 0 / 20 / 0 |
| Hindi with English words, clean | 54% | 5 / 15 / **0** | 0 / 15 / 1 |
| English, dark mode | 0% | 20 / 0 / **0** | 1 / 0 / 16 |
| English, JPEG quality 30 | 0% | 20 / 0 / **0** | 1 / 0 / 16 |
| Hindi, JPEG quality 30 | 76% | 2 / 18 / **0** | 0 / 19 / 1 |
| Hindi with English words, JPEG quality 30 | 59% | 5 / 15 / **0** | 1 / 13 / 2 |
| English, JPEG quality 10 | 1% | 20 / 0 / **0** | 1 / 1 / 15 |
| English, 360 px wide, JPEG 40 | 2% | 18 / 0 / **2** | 2 / 1 / 15 |
| English, 240 px wide | 13% | 3 / 17 / **0** | 1 / 18 / 1 |
| English, 160 px wide | 20% | 0 / 20 / **0** | 0 / 19 / 1 |
| English, right fifth cut off | 3% | 19 / 0 / **1** | 1 / 0 / 16 |
| English, top half cut off | 60% | 4 / 13 / **3** | 1 / 8 / 11 |
| English, between two other messages | 0% | 20 / 0 / **0** | 1 / 0 / 16 |
| English, simulated photo | 9% | 6 / 11 / **3** | 2 / 11 / 7 |
| Hindi, simulated photo | 83% | 1 / 19 / **0** | 0 / 20 / 0 |
| Hindi with English words, simulated photo | 64% | 0 / 20 / **0** | 1 / 16 / 0 |

## Cost on a processor

`run_model_cost.py`, graphics card hidden: 3.9 s to load, 0.4 s to verify the files, **1.9 GB peak memory**, 44 ms a message on one thread and 30 ms on eight, 0.5 to 1.3 s for a 200-word message. Through the whole app about 160 ms.

## Not measured

Live traffic. Messages after 2023. Photos. Any Indian script but Devanagari in numbers. Human labels. Attacks other than padding.
