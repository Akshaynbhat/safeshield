# Independent evaluation (Phase 11)

Model `url-charlr-2026.11.28`, frozen before the test split was read. Fusion rule `max_legacy_decides_popular_and_platforms`
with the Moderate line at 2% of validation genuine URLs. Sources: `evaluation_results.json` (run 2, final),
`evaluation_results_run1_original_rule.json` (run 1), `current_app_test_baseline.json` (the app before this work),
`confusion_matrix.png`.

These figures are measured on held-out public datasets. They are signals about this code on this data, not proof of how it
does on the links a person receives, where malicious links are far rarer than the near-half here.

## The test split

| | |
|---|---:|
| URLs | 198,469 |
| Malicious | 117,048 (phishing 81,790, malware 21,279, defacement 13,976, other 3) |
| Genuine | 81,421 |
| From the 28 Nov feeds only, on domains not seen in training or validation | 31,071 |
| Registered domains shared with train or validation | 0 |

The split is by registered domain (seeded hash), so no site's addresses appear on both sides. Fresh feed URLs whose
domain is in train or validation (43,017 on 345 domains) were set aside rather than tested.

## How often the test split was read

`test_access_log.jsonl` has three entries:

1. 15:16:17 UTC, run 1 of `evaluate.py`.
2. 15:29:31 UTC, run 2 of `evaluate.py`, after the fusion rule changed (below).
3. 15:36:25 UTC, `evaluate_current_app.py`: the app's link risk before this work, for the before-and-after table. It
   chooses nothing.

No line, weight, feature or model was chosen from test results.

### Why there are two runs

After run 1, the app's own test `test_an_ordinary_page_on_a_platform_is_not_flagged_for_being_there` failed: a genuine
pytorch.github.io page read Moderate. That is a contract of the app, not a test-set finding. Checked on **validation**,
the run 1 rule raised the Moderate-or-above false-positive rate on shared platforms to about 18%, hidden by the overall
average. The rule was changed so that the older model alone decides on shared platforms (as it already did on popular
and vetted domains). `select_fusion.py` gained a per-kind limit and was rerun on validation only; then the test split was
read again.

The change made the test result worse, not better: Moderate-or-above recall fell from 72.5% to 66.8%. High was the same.
Both runs are kept.

| App with the classifier | High recall | High FPR | Mod+ recall | Mod+ FPR |
|---|---:|---:|---:|---:|
| Run 1 (classifier counted on shared platforms) | 56.4% | 0.89% | 72.5% | 2.21% |
| **Run 2 (final rule)** | **56.4%** | **0.89%** | **66.8%** | **2.14%** |

## Before and after, as the app reads a link from its address

"Before" is `address.read_address(url).risk`, the app's link risk from the address alone before this work. "After" is the
same with the classifier fused in. High is a link risk of at least 0.6, Moderate-or-above at least 0.3. Page fetches,
threat lists, domain age and redirects are not part of either figure (no link was opened).

| | Before High | After High | Before Mod+ | After Mod+ |
|---|---:|---:|---:|---:|
| Recall | 38.5% | **56.4%** | 49.0% | **66.8%** |
| False-positive rate | 0.42% | **0.89%** | 1.21% | **2.14%** |

Confusion matrix at High, after (`confusion_matrix.png`): TP 65,966, FP 724, FN 51,082, TN 80,697. Precision 0.989,
F1 0.718. At Moderate-or-above: TP 78,152, FP 1,741, FN 38,896, TN 79,680.

The fusion takes the larger of the two risks, so recall can't fall and false positives can't fall either. The cost is
about one extra false alarm per 200 genuine links at High.

### The classifier on its own

| | Value |
|---|---:|
| PR-AUC / ROC-AUC | 0.979 / 0.968 |
| Expected calibration error / Brier | 0.0100 / 0.069 |
| At its High line: recall / FPR | 72.4% / 1.11% (TP 84,782, FP 900, FN 32,266, TN 80,521) |
| At its Moderate line: recall / FPR | 77.8% / 1.99% |
| Older URL model at its own validation line: recall / FPR, PR-AUC | 50.1% / 1.17%, 0.929 |

The standalone model catches more than the app counts, because on popular domains, vetted registries, shared platforms
and short links the app does not let it decide (see "Host kinds").

## By category (genuine URLs included in each row)

| Category | Before High | After High | After Mod+ | Standalone High | Standalone PR-AUC |
|---|---:|---:|---:|---:|---:|
| Phishing | 37.9% | 50.6% | 63.6% | 68.7% | 0.968 |
| Malware | 62.9% | 70.7% | 74.4% | 90.2% | 0.976 |
| Defacement | 5.1% | 67.9% | 73.8% | 67.3% | 0.865 |

Defacement is the largest change: the older model was not trained on it.

## By source

A URL in several sources counts in each. Sources with only malicious URLs have no false-positive rate.

| Source | URLs | Before High (recall / FPR) | After High (recall / FPR) | After Mod+ (recall / FPR) |
|---|---:|---:|---:|---:|
| ealvaradob | 102,216 | 46.5% / 0.41% | 63.4% / 0.64% | 71.3% / 1.73% |
| phishing_legit_urls | 100,509 | 46.3% / 0.41% | 63.2% / 0.59% | 71.1% / 1.67% |
| Kaggle malicious_phish | 82,603 | 17.5% / 0.37% | 57.5% / 0.51% | 64.1% / 1.47% |
| PhiUSIIL | 33,760 | 23.5% / 0.42% | 33.2% / **1.71%** | 54.1% / **3.73%** |
| PhishTank | 16,658 | 25.3% | 28.5% | 50.1% |
| URLhaus | 14,475 | 80.7% | 85.4% | 87.6% |
| OpenPhish | 282 | 21.3% | 23.1% | 78.7% |

(malicious_600k matches Kaggle; it is largely a copy.)

PhiUSIIL is where false alarms grow most: its genuine URLs are bare home-page domains, which the model reads as
suspicious more often (see `error_analysis.md`).

PhishTank's older-model figures are flattered: that model was trained on PhishTank up to 25 November.

## Current feeds versus older datasets

| | URLs | Before High | After High | After Mod+ | Standalone High |
|---|---:|---:|---:|---:|---:|
| 28 Nov feeds only, unseen domains | 31,071 (all malicious) | 51.1% | 55.0% | 67.8% | 79.9% |
| Older datasets | 167,398 | 34.0% / 0.42% FPR | 56.9% / 0.89% FPR | 66.4% / 2.14% FPR | 69.7% / 1.10% FPR |

On the fresh feeds the standalone model holds up (79.9%), but many fresh URLs sit on shared platforms and short links,
where the app gives the decision to the older model, so the app gains only 4 points at High.

## Host kinds (app at High)

| Kind | URLs | Malicious | Before (recall / FPR) | After (recall / FPR) |
|---|---:|---:|---:|---:|
| Ordinary | 133,444 | 89,849 | 49.3% / 0.70% | **72.5% / 1.58%** |
| Popular (top domains) | 39,983 | 7,859 | 10.4% / 0.11% | 10.4% / 0.11% (older model decides) |
| Shared platform | 18,352 | 15,075 | 0% (by design) | 0% (by design); Mod+ 47.6% / 6.41% (older model's own) |
| Short link | 4,273 | 4,248 | 0 | 0 (address can't be judged) |
| Vetted registry | 2,417 | 17 | 0 | 0 |

All the gain, and all the extra false alarms, are on ordinary domains.

## Hard negatives (share of genuine URLs flagged)

| Set | n | App before (older model raw) | Standalone High | App High | App Mod+ |
|---|---:|---:|---:|---:|---:|
| Popular domain with sign-in or payment words | 350 | 2.0% | 4.9% | 0.57% | 0.57% |
| Any genuine URL with such words | 1,372 | 1.9% | 4.7% | 3.2% | 4.5% |
| Genuine short links | 25 | 4.0% | 32% | 0 | 0 |
| Genuine URLs over 150 characters | 1,122 | 1.6% | 0.6% | 0.45% | 0.53% |
| Genuine pages on shared platforms | 3,277 | 7.3% | 0.8% | 0 | 6.4% (older model's own) |

"App before" in this table is the older model's raw score at its validation line, as `evaluate.py` recorded it.

## Hard positives (share of malicious URLs caught)

| Set | n | Older model raw | Standalone High | App High | App Mod+ |
|---|---:|---:|---:|---:|---:|
| On top-100k domains | 10,630 | 39.7% | 69.2% | 7.7% | 8.2% |
| Short, no sign-in words, no path | 40,504 | 38.3% | 59.0% | 41.5% | 52.9% |
| HTTPS, from the 28 Nov feeds | 17,198 | 57.4% | 66.7% | 27.0% | 48.0% |
| On shared platforms | 15,075 | 52.3% | 90.2% | 0 | 47.6% |

The app deliberately gives up these hard positives on popular domains and platforms to keep genuine sign-in pages from
being flagged: a real PayPal sign-in page scores 0.999 on the standalone model. Other checks (threat lists, page content,
domain age, redirects) are what catch these.

## Synthetic set (not real data)

`phishing_link_pattern` (998 generated URLs) is kept apart from training and testing. At High: recall 75.8%, FPR 19.7%,
PR-AUC 0.759. Its genuine half is generated too, so its false-positive rate is not a measure of real false alarms.

## Speed and memory

| | |
|---|---:|
| Per URL, pure Python, including features and evidence | 6.35 ms |
| Whole test split with the app's address reading | 225 s |
| Weights file | 5.35 MB |
| Peak Python memory loading the model | 9.6 MB |
| Peak Python memory scoring 2,000 URLs | 0.59 MB |

## What this does not show

- How often a person's links are malicious. At a 1-in-100 base rate, 0.89% false positives at High would mean most
  High readings are false alarms. The page, threat-list and domain checks must carry weight too.
- Links that need a page fetch to judge (short links, shared platforms, compromised popular sites).
- Datasets built by others: labels were cross-checked (`label_validation_report.md`) but not hand-verified at scale.
