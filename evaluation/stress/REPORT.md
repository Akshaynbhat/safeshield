# TrustFeed stress and adversarial evaluation, 26 November 2026

Branch `eval/stress-campaign-2026-11-26`, from `b9e7f80`.

This is a baseline, so no product code was changed. Every script, result and report is in `evaluation/stress/`, apart from the historical results in `backend/text/evaluation/results/`, which weren't touched. Generated pictures, videos and sounds are in `~/.cache/trustfeed/stress` and aren't committed.

**1,348 test rows** across nine tracks:
- **Each row:** an ID, input, expected and actual result, status, explanation, provenance and a rerun command.
- **Where they are:** `results/<track>.jsonl`, one report per track in `reports/`.
- **Acceptance lines:** set before each track ran, from `docs/ACCEPTANCE.md` where it has one. Video and audio kept their expectations in the scripts, written before the run.

## What the evidence is, and isn't

| Kind | Used for | Labelled |
|---|---|---|
| Real Indian messages, development half | Text baseline only, with out-of-fold model scores | Historically exposed: trained and tuned on. Reported, never judged |
| AI-synthetic messages (112) | Detection and robustness tests | Written by the rules' author. **Not evidence of real-world accuracy** |
| Generated media, data and servers | Functional, robustness, security and load | Known by construction |
| Final message set, locked link sets, pirocheto test set | **Not read** | — |
| Human-verified data | **None was available** | — |

## Scorecard

Each dimension has its own verdict, never a single score.

| Track | Functional | Detection | Robustness | Performance | Security | Reliability |
|---|---|---|---|---|---|---|
| A. Text | PASS | PARTIAL: 84% of synthetic scams; job, investment, support and reworded scams missed. Vague messages read High | **FAIL**: lookalike letters flip 54% of scams to Low; invisible characters turn 0.95 into Low; capitals raise false alarms | PASS: 46 ms CPU, 12 ms GPU | FAIL: evasion by invisible and lookalike characters | PASS: deterministic |
| B. URL | PARTIAL: a bracket in a message crashes the request | PASS on synthetic, 71% on real held-out data. Nested addresses missed offline, given trust 90 | FAIL: the crash | PASS: 17 ms p95 | PASS: no private address reached | PASS |
| C. Image | PASS | INCONCLUSIVE: no labelled images. Generation declared in metadata or C2PA barely moves the level | PARTIAL: OCR good on clean text; spaces lost on photos and blur, so one genuine alert read High | PASS: 1.8 s p50 | PASS: bombs and bad files refused, GPS not copied | **FAIL**: same-style screenshots linked as "the same image", crops missed |
| D. Video | PASS | INCONCLUSIVE: no deepfake data, no validated component | PASS: a 1-second screenshot caught, a single frame not | PASS: 1 to 7 s | PASS | PASS. Frame tampering and audio-video sync NOT IMPLEMENTED |
| E. Audio | PASS | **INCONCLUSIVE**: speech-to-text weights not on this machine. Synthetic-speech detector missed 13 of 15 synthetic voices; the second detector is misnamed and never runs | n/a | PASS | PASS | PASS: never Low when blocked |
| F. Network | PASS | PASS on lockstep and coincidence. **FAIL** on reworded coordination | PARTIAL: garbage platform replies read as a completed search | PASS: 20,000 posts in 0.5 s | n/a | PARTIAL: a non-network error escapes the library (caught by the API) |
| G. Provenance | PASS | not tested: no provider keys | PASS | PASS | PASS: SSRF, redirects, limits, TLS. Numeric IP spellings reach DNS | PASS |
| H. Fusion | PASS | PARTIAL: incomplete evidence is Inconclusive, but vague wording reads High | — | — | — | **FAIL**: a media crash loses the whole case (500) |
| I. Application | PASS | — | PASS: 32 clients, 0 errors | PASS for a small team. About 14 texts a second, long messages 20 s under load | PASS: limits, accounts, origin check, lockout. Rate limiting NOT IMPLEMENTED | PASS: persistence, eviction, restart |

## What it does well

- **The decision is careful about what it doesn't know.** When OCR fails, when a check times out or a model is missing, or when the evidence is blank or too short, the result reads Inconclusive and says why. No unreadable picture read Low in 90 screenshot tests.
- **Combining evidence is sound.** No double counting was found (H11, C-1 to C-3). A quiet check never hides a loud one. Unscored evidence stays unscored. The case, its explanation, its report and its PDF agree.
- **Outside requests are well guarded.** Every private, loopback, link-local and metadata address and every non-web scheme was refused, including through redirects and DNS. Slow, oversized, compressed-bomb and bad-certificate replies fail fast.
- **Input limits, accounts and persistence hold.** Under 32 concurrent clients there were no errors.
- **Common scams with a clear request are caught,** in English, Hindi, Kannada, Tamil, Bengali and code-mixed text, and phishing addresses that imitate listed brands.

## Where it fails

Most severe first.

1. **Text evasion.** Lookalike (Cyrillic) letters flip 54% of flagged scams to Low; spaced or swapped letters flip 36 to 42%. Zero-width characters hide the words the "nothing asked" rule looks for, turning a 0.95 score into Low (`message_evidence.nothing_asked`, `risk._scam`).
2. **Crashes on ordinary input.**
   - A message containing `[https://…](http://…)` or a broken IPv6 address gives a 500 (`message.extract_urls` → `urlsplit`).
   - A crash in media analysis loses the whole upload, typed text included (`main._analyze_upload`).
3. **Vague messages read High** on wording alone, 3 of 5: "Your payment is pending. Kindly do the needful." The model's score passes the 0.92 line with nothing in the message to check.
4. **Model blind spots:** task-based job scams, stock-tip and "zero risk" crypto plans, screen-sharing support scams and polite rewordings score at the model's floor (0.02). They read Low when no rule fires. Under 96 tokens, a few ordinary sentences dilute the model's score to near zero, and only the rules catch the scam.
5. **False matches between pictures.** Different chat screenshots in the same style are linked as "likely the same image" (4 of 5), and a crop isn't linked to its original.
6. **Audio:**
   - Speech-to-text isn't installed here, so nothing in audio or a video's soundtrack is read.
   - One of the two synthetic-speech detectors is misnamed (`motheecreator/…` in the code, `mo-thecreator/…` on the hub), so it never runs.
   - The other flagged 2 of 15 synthetic voices.
7. **Smaller issues:**
   - Nested addresses (`google.com/url?q=<phishing>`) read Low with trust 90 when offline.
   - Garbage platform replies are reported as completed searches.
   - Reworded coordination isn't found.
   - Capitals and leetspeak raise false alarms on genuine messages.
   - OCR that loses spaces isn't marked unreliable when the text holds digits.
   - A Stable Diffusion tag or signed C2PA AI declaration reads Moderate or Inconclusive.
   - No rate limiting.
   - Numeric IP spellings reach DNS.
   - Provider page addresses aren't cleaned a second time.
   - The calibration error is 0.136, and the middle of the score scale reads far too high.

## Recommendations, in order

| # | Change | Fixes | Effort |
|---|---|---|---|
| 1 | Catch `ValueError` from `urlsplit` in `message._clean_url`, and wrap `analyze_media` in `_analyze_upload` so a crash leaves the rest of the case | Two 500s on user input | Small |
| 2 | Normalise message text before rules and model: NFKC, drop zero-width and format characters, fold confusables as `links.py` already does for domains; test again with the perturbation suite | The largest evasion | Small to medium |
| 3 | Make "nothing asked" and "too little text" set `blocks_low`, so an uncounted score reads Inconclusive, not Low | A 0.95 scam reading Low | Small |
| 4 | Cap wording-only High when there is no link, number, money or request in the message, or require a backing fact for High | Vague messages reading High | Small; measure on the development set |
| 5 | Fix the detector ID `motheecreator` → `mo-thecreator`, and fetch the Whisper weights (about 970 MB; needs your permission) so speech can be tested at all | Audio track | Small, plus download |
| 6 | Read addresses inside query parameters of known redirectors (google.com/url, l.facebook.com, `?url=`) offline | Nested phishing given trust 90 | Small |
| 7 | Count digits and punctuation in `run_together`, or measure the share of tokens over 12 characters | OCR jumble read as a scam | Small |
| 8 | Require more than layout to call two screenshots the same: OCR text agreement, or a stricter distance for text-heavy pictures | False related-media links | Medium |
| 9 | Report platforms that answer non-JSON as failed | Outages shown as searches | Small |
| 10 | Train or augment the model on case-varied, obfuscated and task-scam wording; add scam types the model misses to the rules; revisit windows under 96 tokens | Detection gaps | Large; needs new data, and the final set is nearly spent |
| 11 | Rate limiting per address, if the server is ever shared | Exhaustion | Small |

Each fix should be measured on the development data and the stress suites here, then compared with these baselines. The baselines are never overwritten.

## Blocked or not testable here

| Item | Why |
|---|---|
| Speech-to-text, and speech in video | Whisper weights not downloaded. Needs your permission (about 970 MB) |
| AI-image and deepfake detection quality | No labelled images or videos on this machine |
| Real phone screenshots and photos | None available |
| Indian-language speech | No voice or recording |
| Real platform behaviour, provider search quality | Offline by design; no API keys |
| Synthetic-speech false alarms | No real recordings |
| Human-verified labels | None |

## Reproduce

```
powershell -File evaluation/stress/make_speech.ps1
.venv312/Scripts/python -m evaluation.stress.eval_text
.venv312/Scripts/python -m evaluation.stress.eval_text_perf
.venv312/Scripts/python -m evaluation.stress.eval_url
.venv312/Scripts/python -m evaluation.stress.eval_image
.venv312/Scripts/python -m evaluation.stress.probe_related
.venv312/Scripts/python -m evaluation.stress.eval_video
.venv312/Scripts/python -m evaluation.stress.eval_audio
.venv312/Scripts/python -m evaluation.stress.eval_network
.venv312/Scripts/python -m evaluation.stress.eval_provenance
.venv312/Scripts/python -m evaluation.stress.eval_fusion
.venv312/Scripts/python -m evaluation.stress.eval_app
```

The image and video tracks need Microsoft Edge or Chrome to draw screenshots. All run offline. Every track writes to `evaluation/stress/results/` and nowhere else.

## Corrections made during the campaign

Test-harness mistakes were fixed and the tracks re-run before results were recorded:
- documentation IP ranges used as "public" in the mock web;
- my log counting attempts as connections;
- a duplicate test that cut IDs short;
- the fake provider names hitting the cache;
- a wrong speech-check field.

Two of my runs also wrote fake entries into the real provenance cache (`~/.cache/trustfeed/provenance`). They were found by their fake provider names and deleted, and the script now uses a temporary cache. The track reports keep failures against the line set beforehand, even where the design disagrees with my line (D12-b, D14-d, I-19), and say so.
