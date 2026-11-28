# Robustness tests (Phase 11)

**Synthetic.** These 30 cases were written by hand in `src/url_detection/training/robustness_cases.py` to probe
behaviour. They were not observed in the wild, were not used for training, and are not a measure of real-world
accuracy.

Each malicious-looking case uses reserved names (`.example`, `.test`, documentation IP ranges). The benign cases are
public pages of well-known services. No link was opened: only the address string is read.

Results come from `evaluation_results.json` → `robustness_cases`. In the tables, "Model" is the classifier's own level
and "App" is the link level after fusion.

## Genuine pages that use scam words

| Case | Host kind | Model score | Model | App |
|---|---|---:|---|---|
| Major provider's login page | popular | 0.870 | moderate | none |
| Payment login | popular | 0.999 | high | none |
| Enterprise sign-in | popular | 0.989 | high | none |
| Retail sign-in | popular | 0.999 | high | none |
| Indian bank portal | popular | 0.720 | none | none |
| Indian rail booking | popular | 0.314 | none | none |
| Account security page | popular | 0.513 | none | none |
| Support article | popular | 0.139 | none | none |
| Bank payments page | popular | 0.070 | none | none |
| Verify-email link on a reserved domain | popular | 0.984 | high | none |
| Short link | shortener | 0.996 | high | none (can't be judged from the address) |
| Very long Wikipedia URL | popular | 0.017 | none | **high** |
| Long technical URL with fragment | popular | 0.305 | none | none |

The classifier alone flags real sign-in pages High. The reason is in the data: the training data has malicious copies
of these pages but almost no genuine sign-in pages of popular sites. This is why the app lets the older model decide on
popular domains.

The Wikipedia URL reads High in the app because the **older** model flags it (a long run of `x`). This was already the
app's behaviour before this work and is noted, not changed.

## Malicious patterns on reserved names

All 9 cases read High on both the model and the app:

- A brand used as a subdomain of another domain.
- A bank login on a raw IP.
- A malware binary on an IP and port.
- A digit-swap lookalike.
- A punycode lookalike.
- A real host name used as a prefix.
- An open redirect.
- An Indian KYC scam pattern.
- A short, clean-looking domain (`kyc.example`, scoring 0.970).

## Hostile or broken input

| Case | Crashed | Model | App |
|---|---|---|---|
| Empty | No | no score | none |
| Plain text | No | moderate (0.871) | moderate |
| `javascript:` scheme | No | none (0.133) | none |
| Broken IPv6 | No | no score | none |
| 5,000-character host | No | high (0.997) | high |
| Non-Latin host and path | No | moderate (0.899) | high |
| Control characters | No | none (0.473) | none |
| Only percent signs | No | high (0.932) | high |

Nothing crashed. Inputs that aren't URLs still get a score, and the app passes it on. The page's other checks and its
"Inconclusive" rule still apply.

"Plain text" reading Moderate would be a weakness if it reached a person. It doesn't through the API, which rejects such
input before any model runs: the end-to-end check sends `not a url at all` and gets HTTP 422 (`e2e/case_invalid_url.json`).

## Also covered by unit tests

| File | Tests | What they cover |
|---|---:|---|
| `tests/url_detection/test_features.py` | 23 | Hostile input to the feature extractor, with no network calls |
| `tests/url_detection/test_char_hashing.py` | 12 | Hashing that matches scikit-learn |
| `backend/api/tests/test_url_classifier_integration.py` | 10 | A missing model, a model turned off, popular hosts, platforms and short links in the app |
