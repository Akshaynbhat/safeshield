# Where this project came from

Extracted on 28 November 2026 from TrustFeed, branch `release/problem-statement-alignment`, commit `590ed90`.
TrustFeed was only read. The history of the carried-over work is in [history/TRUSTFEED_COMMIT_LOG.txt](history/TRUSTFEED_COMMIT_LOG.txt),
and its original documents are beside it, unchanged apart from one removed user name. They also describe features that are not here.

**Check the event's rules on reusing earlier work** before presenting: the brief mentions a 24-hour build.

## Carried over

- Message checks: rules, normalisation, the MuRIL classifier and its score, training, fitting and evaluation scripts.
- URL checks: address rules, lookalike domains, host and URL models, threat list, live link checks, training and evaluation.
- Claim checks (text work, though the brief doesn't ask for them).
- API, history, accounts, security protections, reports, offline replay, dashboard, browser extension.
- Text and URL stress tests, results and datasets documentation.

## Left behind

Image, video and audio checks, screenshot reading, source search, spread and network analysis, live monitoring, the
Gemini action packet, and the tests of those. The saved cases database (`trustfeed.db`) was not copied.

## Changed on the way

| Change | Why |
|---|---|
| `safe_http.py` moved from `backend/provenance` to `backend/text` | The link checks need it |
| Media and network parts removed from the API, scoring, reports and dashboard | Not in the brief |
| Data and weights live in `local_data/` | So training here can't overwrite TrustFeed's files |
| Ports 8010 and 5183, database `cases.db`, its own cookie name | So both projects can run side by side |
| `PROVENANCE_REPLAY_PATH` is now `OFFLINE_MODE` | There is no source search here |
| The extension asks only for access to the local server | It no longer downloads media |

The message and URL scoring code was not changed on purpose.

## Local data

662 files, 1.50 GB, in `local_data/`. Not in Git. Model files:

| File | Bytes | SHA-256 |
|---|---:|---|
| `local_data/models/scam-classifier-in/config.json` | 648 | `ce31cff5cfaa63c8ad84a4e457c807dfd92c954c2fa1e96d512495802632d6fd` |
| `local_data/models/scam-classifier-in/model.safetensors` | 475,139,068 | `347ce44b246cad39b0e2324c92760a14878115086a4121055025fe19913f5887` |
| `local_data/models/scam-classifier-in/special_tokens_map.json` | 132 | `3c3507f36dff57bce437223db3b3081d1e2b52ec3e56ee55438193ecb2c94dd6` |
| `local_data/models/scam-classifier-in/tokenizer.json` | 6,408,635 | `54b98771b7ec873a2423ac7c1530abec77e615f430fd65d28fbccc4b86653341` |
| `local_data/models/scam-classifier-in/tokenizer_config.json` | 1,355 | `8193645dc1c8f6b9ad5b6ae728bbc5bc6ea285db35337ed84df1bbe9cdf212b0` |
| `local_data/models/scam-classifier-in/vocab.txt` | 3,162,999 | `b96cc938b4009d063a605930cb82aef2c91ee52a94e94e6fcb78510d4ee5310b` |
| `local_data/models/scam-classifier-in-before/added_tokens.json` | 103 | `ca77d117b909c51ea78d9405e28fcfd570a9050911ca459ae0f5119393944aee` |
| `local_data/models/scam-classifier-in-before/config.json` | 699 | `4ed943709ff4ebc105d0696e07ae5b581ddfd5e8f09ea8a91ea49a356b0d5590` |
| `local_data/models/scam-classifier-in-before/model.safetensors` | 267,844,848 | `1bb3028d7887b90afbf87ba2b41e59a0239c0b8335150d10a482c0a49434ce87` |
| `local_data/models/scam-classifier-in-before/special_tokens_map.json` | 732 | `5aa43c2f985a25296d5a5ce621c2f77376ca8091a47993c492fd5460b895b140` |
| `local_data/models/scam-classifier-in-before/tokenizer.json` | 712,395 | `8c5c846388655a8364470613b3219ba84f7278876ebdcec71dd5cc0a3bc78cd3` |
| `local_data/models/scam-classifier-in-before/tokenizer_config.json` | 2,292 | `9a6b7a621cb9ef2c974ee8896d767ad366e6db01ba78cff43d8c84bb256c4e29` |
| `local_data/models/scam-classifier-in-before/vocab.txt` | 231,508 | `07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3` |

Public base models (MuRIL, the fallback classifier, the entity model) are in the Hugging Face cache and can be
downloaded again.

## Checked on 28 November 2026

| Check | Result |
|---|---|
| Same decisions as TrustFeed `590ed90`: 1,733 development-half messages, 120 examples, 185 links, 3 combined, offline | All 2,041 identical: level, score, trust score, components, signs and advice |
| URL stress run against TrustFeed's recorded results | All 96 cases gave the same output |
| API and message and link tests | 648 passed |
| The same tests without PyTorch or any downloaded model | 643 passed, 5 skipped |
| Lint (`backend`, `tools`, `data`) and type check | Clean. Two type rules are off in `safe_http.py`, which was not checked before |
| Dashboard type check, lint, tests and build | Passed, 42 tests |
| Every dashboard page rendered against real API answers (simulated DOM) | No errors, no unknown routes |
| Invented samples (`data/samples/run_samples.py`) | 21 of 22. `conspiracy_language` reads Moderate, not Inconclusive, as it also does in TrustFeed |

Not checked: the dashboard and extension in a real browser, the GitHub workflow, and a fresh install from `SETUP.md`.
No final evaluation set was read.
