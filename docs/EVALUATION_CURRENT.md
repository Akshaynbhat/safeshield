# The current app on real Indian messages (development split)

| | |
|---|---|
| Commit measured | `762d1ff` (main, 29 November 2026) |
| Run | 29 November 2026, 05:36 UTC; label `current_762d1ff` in `backend/text/evaluation/results/app_real_eval.json` |
| Split | **Development only**. The final split wasn't run or read |
| Messages | 1,733 real Indian messages: **54 scams**, 91 service, 85 bank alerts, 631 adverts, 872 chat |
| Command | `python -m backend.text.evaluation.run_app_eval --split dev --label current_762d1ff --write` |
| Held-out method | The live model was trained on these messages, so its scores are replaced by 3-fold held-out scores of the same MuRIL recipe (`local_data/scam_folds/muril.json`). Each message is scored by a model that never saw it |
| Pipeline | Everything else is the app as it runs: rules, links, payment checks, the combined score and the level shown |
| Turned off | Nemotron (no API key in the environment) and live link checks (threat feeds off). No message reached any outside service |
| Model | `google/muril-base-cased`, trained here 2026-11-25, weights `347ce44b` |

These figures replace the README's older ones, which came from TrustFeed commit `55e03ca`. The final split, the set
held back for one last independent check, wasn't used.

## Scam versus genuine

"Genuine" means service, bank alerts, adverts and chat.

| Measure | Caught = Moderate or above | Caught = High or above |
|---|---:|---:|
| Precision | 11.1% | 33.1% |
| Recall | 90.7% | 81.5% |
| F1 | 0.198 | 0.471 |
| Accuracy | 77.1% | 94.3% |
| False positive rate | 23.4% | 5.3% |
| False negative rate | 9.3% | 18.5% |
| TP / FP / FN / TN | 49 / 392 / 5 / 1,287 | 44 / 89 / 10 / 1,590 |
| Recall, 95% interval | 80.1% to 96.0% | 69.2% to 89.6% |
| False positive rate, 95% interval | 21.4% to 25.4% | 4.3% to 6.5% |

**How to read these figures:**

- **Precision is low because scams are rare here:** 54 in 1,733, about 3%. A small false-positive rate among 1,679
  genuine messages outnumbers the scams.
- **Only 54 scams, so recall is uncertain.** At High, the 95% interval runs from 69% to 90%.
- **Ranking quality:** over all messages the score's PR-AUC is 0.610, Brier score 0.062, calibration error 0.141.
- **About the intervals:**
  - The recall intervals are Wilson intervals, stored in the results file for the scam category.
  - The false-positive intervals are Wilson intervals computed here from the stored counts with the same function
    (`run_app_eval.wilson`).

## The three classes the app shows

How many messages of each kind went to each class.

| Actual | Safe (Low) | Suspicious (Inconclusive or Moderate) | Potentially fraudulent (High or Critical) |
|---|---:|---:|---:|
| Real scams (54) | 5 | 5 | 44 |
| Service (91) | 54 | 28 | 9 |
| Bank alerts (85) | 69 | 10 | 6 |
| Adverts (631) | 373 | 186 | 72 |
| Chat (872) | 791 | 79 | 2 |

**Most false alarms are adverts.** 258 of 631 adverts (41%) read Suspicious or above, and so do 41% of service
messages.

**No message read Inconclusive**, because with Nemotron and live checks off nothing is left open.

## By script

Figures are given as Moderate or above / High or above.

| Script | Scams | Genuine | Recall | False positive rate | Precision | F1 |
|---|---:|---:|---|---|---|---|
| Latin | 44 | 1,659 | 90.9% / 81.8% | 22.9% / 5.1% | 9.5% / 29.8% | 0.172 / 0.436 |
| Devanagari | 10 | 14 | 90.0% / 80.0% | 57.1% / 21.4% | 52.9% / 72.7% | 0.667 / 0.762 |
| Other Indian scripts | 0 | 6 | n/a | 66.7% / 16.7% | n/a | n/a |

The Devanagari and other-script rows are far too small to rely on: 24 and 6 messages.

## By source

Figures are given as Moderate or above / High or above.

| Source | Scams | Genuine | Recall | False positive rate | Precision |
|---|---:|---:|---|---|---|
| IMC 2025 reports | 45 | 109 | 91.1% / 82.2% | 46.8% / 11.0% | 44.6% / 75.5% |
| junioralive | 6 | 662 | 100% / 83.3% | 25.7% / 5.0% | 3.4% / 13.2% |
| IIIT-Delhi 2011 | 3 | 765 | 66.7% / 66.7% | 16.9% / 4.3% | 1.5% / 5.7% |
| paulpriyam | 0 | 58 | n/a | 44.8% / 8.6% | n/a |
| pennywise (bank alerts) | 0 | 85 | n/a | 18.8% / 7.1% | n/a |

The IMC 2025 "genuine" messages are reports people posted about their bank's or shop's real messages, so they look
like scams on purpose. That's why their false-positive rate is high.

## Speed

**118.5 ms per message** through the whole app, on an NVIDIA GeForce RTX 4050 Laptop GPU. The figure leaves out the
message model's own inference, because the held-out scores are looked up rather than computed. On a machine running the
live model, add the model's time per message.

## Compared with the earlier development run

The results file also holds `dev_after`, a run on 25 November 2026 on the same 1,733 messages.

| Line | Earlier run (25 Nov) | This run |
|---|---|---|
| Moderate or above | precision 20.3%, recall 90.7%, false positives 11.4% | precision 11.1%, recall 90.7%, false positives 23.4% |
| High or above | precision 34.1%, recall 79.6%, false positives 4.9% | precision 33.1%, recall 81.5%, false positives 5.3% |

The High line has barely moved. **The Moderate line now flags twice as many genuine messages, mostly adverts and
service messages.**

### Why, found on the development split

**The scoring didn't get worse. Results that used to read Inconclusive now read Suspicious.**

The same evaluation was run on earlier commits:

| Commit | Moderate-or-above false positives | Note |
|---|---:|---|
| `94a3de3`, the first commit | 11.4% | Matches the 25 November run |
| `1b64343` | 12.3% | |
| `235e086` | 12.3% | |
| `2f3d21a` | 12.3% | |
| `d6eea1c` "Three classes only" | **23.4%** | |

In that commit an Inconclusive level, meaning a check that couldn't finish, became Moderate ("Suspicious"), as the brief's
three classes and the rule "an unfinished check never reads as Safe" require. Before it, Inconclusive wasn't counted in
"Moderate or above", but users still didn't see those messages as Safe. Genuine messages shown as anything but Safe went
from 20.0% (25 November: 336 of 1,679) to 23.3% now (392).

**What holds the 166 genuine messages that read Suspicious with a scam score under 0.3:**

| Reason | Messages |
|---|---:|
| A short link (bit.ly, 1kx.in, fkrt.it, smsd.in and others) the address can't be judged from | about 110 |
| Phrase-list hits that are shown but not scored | 49 |
| Inconsistency hits that are shown but not scored | 7 |

The other 26 are held by the scam-message check itself, such as wording scoring about 59 out of 100 with no link or
number in it.

**The short-link count depends on how the test was run.** This evaluation runs with live link checks off, so short
links are never followed. In the app, links are opened on the server and the destination is judged, so some of these
would be decided either way. Real scam links can't be opened while testing (CLAUDE.md), so that effect isn't measured
here.

**If fewer genuine messages should read Suspicious,** these are product decisions, each to be checked on the development
split:

- follow short links in adverts;
- let shown-only phrase and inconsistency hits stop holding a result above Low on their own.
