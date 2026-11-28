# Scoring hardening and release gates

## Scope

The application score is a triage signal, not a probability or a fraud verdict.
Only the message and link components are measured enough to contribute to the
numeric risk score. Contextual reading, claim checks and language heuristics may
make a result **Inconclusive**, but must not raise the numeric score until they
are evaluated on labelled data.

## Safeguard applied

`RISK_WEIGHTS` may set a component to `0` while an operator evaluates that
component. Previously, that setting could turn a Moderate-or-higher finding into
`Low`. That was a fail-open outcome. A disabled component now stays out of the
numeric fusion but holds a Low result at **Inconclusive**. This includes a
lookalike URL, a strong message rule, and a threat-list match.

## Required before changing score thresholds or claiming new accuracy

1. Keep a versioned validation set separate from training and final test data.
   It must include genuine bank/service notices, promotions, normal chats,
   Indian-language messages, obfuscated scam text, short links, shared-platform
   pages, popular-domain pages and newly reported phishing URLs.
2. Evaluate each component alone and the fused result. Record recall,
   false-positive rate, precision, F1, PR-AUC and calibration error. Break every
   result down by message language/type and URL host kind.
3. Tune model lines and component weights only on the validation set. Do not tune
   them against the final test set.
4. Evaluate once on a fresh, untouched holdout set. Publish the code version,
   dataset makeup, sample sizes and confidence intervals alongside the result.
5. Add every confirmed false positive and false negative from review feedback to
   the next labelled evaluation set, after independent verification.

## Non-negotiable policy checks

- A short link or opaque shared-platform ID is **Inconclusive** until its final
  destination is safely checked.
- A missing model, unreadable text, failed live check or too-short message must
  never make the result appear safer.
- A single URL model must not make an address Critical.
- Critical requires a precise threat-list match, another sure signal, or two
  independent High components.
- A score is displayed as risk ranking only; it is never described as the chance
  that a specific message or URL is fraudulent.

## Verification commands

From the repository root:

```powershell
python -m pytest backend/api/tests/test_risk.py backend/api/tests/test_scam_score.py backend/api/tests/test_url_model.py -q
python -m pytest backend/text -q
python -m pytest tests/url_detection -q
```

Run the existing evaluation scripts only on their intended split. The final test
sets documented in `docs/EVALUATION.md` were already read repeatedly; use fresh
labelled data for a new final accuracy claim.
