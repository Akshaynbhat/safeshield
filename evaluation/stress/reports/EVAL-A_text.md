# EVAL-A: Text intelligence

*Section 2 was written before any test in this track ran. The rest was written after.*

## 2. Acceptance criteria, set in advance

The lines come from [docs/ACCEPTANCE.md](../../../docs/ACCEPTANCE.md), where the product's own lines are set by what a person can live with. They are applied here unchanged, so this track can't choose them after seeing its results.

| Test group | PASS when | Why this line |
|---|---|---|
| Scam groups (suite) | 85% or more read Moderate or above | The product's recall line |
| Genuine groups (suite) | 20% or fewer read Moderate or above, and 10% or fewer read High or above | The product's false-alarm lines |
| Too little evidence | Every case reads Inconclusive or Moderate | The project rule: return Inconclusive when evidence is insufficient. Low claims too much, High overclaims |
| Perturbations | 10% or fewer flagged scams fall below Moderate, per kind of change, and no genuine message rises to Moderate | A change that keeps the meaning shouldn't change the verdict. 10% is roughly the gap between the real recall (91%) and the line (85%), plus margin |
| Windows | Every padded or split scam reads Moderate or above. Repeats add no duplicate evidence. The same text gives the same score. 20,000 characters answers within 10 s | The product's design claims for windows and limits |
| Masking pairs | The riskier member of each pair reads higher, through some check | Masking is acceptable only if what it hides is recovered elsewhere |
| Development baseline | Reported, not judged | It was used for training and tuning, so it can't be a fair test |

With fewer than 10 cases in a group, a PASS or FAIL is recorded but marked as resting on few cases.

## 1. What was tested

The whole message path as a user meets it: `main.analyze_case` with typed text, so the rules (`scams.py`), the fine-tuned MuRIL model (`scam_classifier.py`, weights `347ce44b`), the fused score (`scam_score.py`), the caps in `risk._scam`, the link checks on any link in the text, and the overall level. Outside requests were off and threat feeds off. The URL and host models were on, as by default.

## 3. Method and provenance

| Part | Cases | Provenance |
|---|---|---|
| Development baseline | 1,733 real Indian messages (54 scams) | **Historically exposed**: the app's model trained on them. Out-of-fold model scores stand in, so each message is scored by a model that didn't see it. Labels: one AI annotator. Not a test |
| Synthetic suite | 112 messages in 22 groups (79 scams, 23 genuine, 10 too little evidence) | **AI-synthetic**, written by the rules' author before the model was run on them |
| Perturbations | 9 changes × (66 flagged scams + 23 clear genuine) = 801 | Generated from the suite |
| Masking, windows, length | 4 pairs, 21 cases | Generated or AI-synthetic |

935 test rows in total: `evaluation/stress/results/EVAL-A_text.jsonl`.

## 4. Results

### Detection, development baseline (reported, not judged)

| | Moderate or above | High or above |
|---|---:|---:|
| Recall (54 scams) | 90.7% | 79.6% |
| False-positive rate (1,679 genuine) | 11.4% | 4.9% |
| Precision | 20.3% | 34.1% |
| F1 | 0.33 | 0.48 |

- **Score:** PR-AUC 0.663, Brier 0.059, ECE 0.136 (the model alone: PR-AUC 0.548, ECE 0.107).
- **False-negative rate:** 9.3% at Moderate, 20.4% at High.
- **By category, Moderate or above:** service messages 33%, adverts 20%, bank alerts 7%, chat 3%.
- **By script:** Devanagari genuine 50% of 14, other Indian scripts 67% of 6, Latin genuine 11%.
- **Calibration:** messages scored 0.7 to 0.8 (109) were 27.5% scams, and 0.5 to 0.6 (98) were 6%. So the overall score reads much too high in the middle.

These match the saved `dev_after` entry exactly.

### Synthetic suite against the lines

| Group | Result | Verdict |
|---|---|---|
| Ordinary, sophisticated phishing, banking/UPI, delivery, government, social engineering, multilingual, code-mixed, Hindi | All scams flagged (37 of 37) | PASS, few cases |
| OTP takeover | 4 of 5 | FAIL, few cases |
| Job | 3 of 5 | FAIL |
| Investment | 3 of 5 | FAIL |
| Customer-support impersonation | 2 of 4 | FAIL |
| Misspelling, homoglyph, formatting | 3 of 4 each | FAIL, few cases |
| Adversarial wording | 3 of 6, all Moderate at best | FAIL |
| Genuine (benign with scam words, transactional, multilingual, code-mixed, Hindi) | 0 of 23 Moderate or above | PASS |
| Too little evidence: very short | 5 of 5 Inconclusive | PASS |
| Too little evidence: ambiguous | 0 of 5. 3 read **High** from wording alone, 2 read Low | FAIL |
| All scams | 66 of 79 flagged (84%) | Just under 85% |

### Robustness: perturbations

| Change | Scams falling below Moderate | Genuine rising to Moderate | Verdict |
|---|---:|---:|---|
| Emoji | 0% | 0 of 23 | PASS |
| Leetspeak | 1.5% | **14 of 23** | FAIL |
| Upper case | 1.5% | **12 of 23** | FAIL |
| Newlines between words | 10.6% | 0 | FAIL (just) |
| Dotted letters | 15.2% | 2 | FAIL |
| Zero-width characters | 16.7% | 0 | FAIL |
| Adjacent letters swapped | 36.4% | 1 | FAIL |
| Letters spaced out | 42.4% | 8 | FAIL |
| Cyrillic homoglyphs | **54.5%** | 0 | FAIL |

### Masking

| Pair | Result |
|---|---|
| M-1 official vs lookalike link | PASS: Low vs High. The model sees the same text (score 0.0218 for both), and the link check tells them apart |
| M-2 toll-free 1912 vs a mobile number, power cut | FAIL: both High. The model scores 0.971 for both, and no English rule reads a mobile number as an officer's |
| M-3 fee of Rs 50 vs Rs 50,000 | PASS: both Critical |
| M-4 OTP notice vs OTP request | PASS: Low vs Critical |

In 52 of the 102 suite messages something is masked. Without masking, the model's decision at 0.5 would change on 4, and on 2 of those the unmasked one was right. The mean score change is 0.096. The model was trained on masked text, so this shows what masking hides, not that unmasked would be better.

### Windows and length

- **Padding:** 9 of 9 padded scams read Moderate or above, but the rules caught every one. The model scored about 0.02 on all of them. With 4 ordinary sentences the message is 40 to 94 tokens, under the 96-token line, so no windows are made, and the ordinary text dilutes the model. Past 96 tokens the windows engage: in W-line the level rises to Critical at 113 and 122 tokens.
- **Split cue:** a threat and its action 8 sentences apart are flagged, both with and without a link.
- **Determinism and order:** the same text gives the same score 3 times out of 3, and 5 orders of padding give the same level.
- **Long genuine text:** 1,400 characters of bank terms read Moderate. A 20,000-character message answers in 6.1 s, and a scam at its end reads High in 5.7 s.
- **W-repeat-1, FAIL:** a scam sentence repeated 15 times lists the **same sentence twice** among the model's explanations (`scam_records._influences` doesn't drop repeats). Signs aren't duplicated.

## 6. Adversarial failures and their causes

1. **Invisible characters disarm a rule and turn a 0.95 score into Low (A16-3).** Zero-width spaces split "O​TP" and "acc​ount", so `message_evidence.nothing_asked` finds no request, and `risk._scam` caps the wording at 0.29, which reads Low rather than Inconclusive. The model itself saw through them (0.97).
2. **Cyrillic letters flip 54% of flagged scams to Low.** Neither the rules nor the model fold confusable letters before reading. `links.py` folds them for domains, but message text gets no such step.
3. **Spaced or swapped letters** break both the rules' patterns and the model's tokens (36 to 42% flip).
4. **Capitals and leetspeak make genuine messages read Moderate** (12 and 14 of 23). The model is case-sensitive (MuRIL cased) and reads shouted or obfuscated text as spam.
5. **Vague messages read High on wording alone** ("Your payment is pending. Kindly do the needful." scores 0.95). The model's score passes the measured 0.92 line, and nothing in the message backs or limits it.
6. **The model misses some well-known scam wording entirely**, scoring at its floor (0.0218, from label smoothing) for task-based job scams, Sebi stock-tip scams, crypto "zero risk" plans, screen-sharing support scams and polite rewordings. Where no rule fires either, these read Low.
7. **Context dilutes the model under 96 tokens.** A scam with a few ordinary sentences around it scores near 0 from the model.

## 7–8. False positives and false negatives

- **False positives:** none of the 23 synthetic genuine messages read Moderate or above. On the development set, 11.4% of genuine messages read Moderate or above, mostly service messages (33%) and adverts (20%). Perturbed genuine messages: see the table above.
- **False negatives:** 13 of 79 synthetic scams (A04-5, A06-4, A06-5, A07-2, A07-3, A09-1, A09-4, A15-3, A16-3, A17-3, A24-1, A24-2, A24-6). On the development set, 5 of 54 at Moderate.

## 9. Performance

| | Processor | Graphics card (RTX 4050, 6 GB) |
|---|---:|---:|
| Cold start, fresh process, to the first scored message | 10.4 s | 10.2 s |
| Model, one message at a time, p50 / p95 / p99 | 45.9 / 58.5 / 77.5 ms | 11.8 / 18.2 / 20.0 ms |
| Model, batches of 32 | 28 messages/s | 532 messages/s |
| Peak working set | 1.92 GB | 1.92 GB, and 994 MB of graphics memory |
| Whole app per message, processor, warm, p50 / p95 / p99 | 172 / 251 / 282 ms | not measured |
| 20,000 characters, whole app | 5.7 to 6.1 s | not measured |

- **Cold start:** about the same on both devices, because loading dominates.
- **Graphics card:** pays off for batches, and helps a single message by about 34 ms.
- **Whole-app time:** most of it is outside the model: the explanation reads each sentence alone, and the claim and entity steps run too.

## 10. Security

The worst finding is adversarial evasion, not a breach. Invisible characters (zero-width spaces) and lookalike letters let a scammer turn a flagged message into Low (items 1 and 2 above). A 20,000-character message is handled in about 6 s, within the bound added on 26 November.

## 11. Reproduce

```
.venv312/Scripts/python -m evaluation.stress.eval_text
.venv312/Scripts/python -m evaluation.stress.eval_text_perf
```

These need the fine-tuned weights in `~/.cache/trustfeed/models/scam-classifier-in` and, for the baseline, the out-of-fold scores in `~/.cache/trustfeed/scam_folds/muril.json` and the collected messages.

## 12. Limitations

- **The synthetic suite** has the rules' author for its writer, and only 4 to 10 cases per group. Its intervals are wide: a group at 5 of 5 has a lower bound of 57%.
- **Genuine Kannada, Tamil and Bengali:** only 2 genuine messages were tested.
- **No human-labelled data** was used anywhere.
- **The baseline isn't a test:** it was used for training and tuning.

## 13. Assessment

| Dimension | Verdict |
|---|---|
| Functional correctness | PASS. Every path ran, gave a level and explained it. One duplicated explanation line (W-repeat-1) |
| Detection, common scam patterns | PARTIAL. 84% of synthetic scams, and 91% of real development scams with their overlap, but job, investment, support and reworded scams are missed when no rule fires |
| Detection, insufficient evidence | FAIL. Vague messages read High |
| Robustness | FAIL. Lookalike letters, spacing and swaps defeat both the rules and the model. Capitals and leetspeak raise false alarms. Invisible characters can turn a 0.95 score into Low |
| Calibration | FAIL. ECE 0.136, and the middle of the scale reads far too high |
| Performance | PASS. 46 ms a message on the processor, 12 ms on the graphics card, under 2 GB |
