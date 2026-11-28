# Security and privacy review, 26 November 2026

Checked by one developer, by reading the code and running the checks below. Not a penetration test.

| Area | What was checked | Result |
|---|---|---|
| Server-side requests | `backend/provenance/safe_http.py`: addresses are checked when each connection opens, redirects one at a time, only http/https on 80 and 443, no proxies, size and time limits | PASS |
| Image decoders | Web images were opened with any decoder Pillow has, before the format was checked | FIXED: only named formats. `backend/provenance/service.py`, `backend/media/forensics.py` |
| Dependencies, Python | OSV query of all 89 locked packages | FIXED: Pillow 12.3 had 43 advisories, 5 critical, now 13.0. Also pytest, setuptools. LEFT: see below |
| Dependencies, npm | `npm audit` | FIXED: 10 advisories, all in test tools. Now 0 |
| Request size and time | Every check against 20,000-character hostile texts | FIXED: line breaks took the rules 8 minutes, and `a.a.a` took the masking 25 seconds. Now under 10 seconds in total, with a test |
| Malformed input | Wrong types, empty, control characters, odd addresses, path and SQL injection in IDs | PASS: 4xx or a normal result, no 500 |
| Uploads | Type from content and not the name, size before reading, pixel limits, files deleted after | PASS |
| Model loading | safetensors and `allow_pickle=False` only. Every file of the trained model is checked by SHA-256 at start | FIXED: only the weights were checked, not the tokenizer |
| Moving the model | `model_bundle.py` unpacks named files only, into a new folder, and swaps after checking | PASS, with tests for bad zips |
| Evasion | Ordinary text around a scam hid it from the model (0.97 to 0.02) | FIXED in part: long texts are also read in windows, which say Moderate at most |
| Disguised words (stress campaign, 26 November) | Lookalike letters, invisible characters, spaced letters and leetspeak turned flagged scams Low | FIXED in part: `backend/text/normalise.py` undoes them before the rules and the model read a message; links are still judged as sent. Swapped letters and new wording remain. See `evaluation/stress/FIXES.md` |
| Crashes on input (stress campaign) | A bracket in a message, and a failed media check, gave a 500 | FIXED, with tests |
| Numeric IP spellings (stress campaign) | `2130706433` and `0x7f000001` reached DNS | FIXED: refused unless written as a standard dotted address |
| Consent | With a Gemini key set, opening the action tab sent lines quoting the submission to Google | FIXED: only when the submitter allowed outside services |
| Stored data | Saved checks quote the submission in a local SQLite file, with no way to delete one | FIXED: delete in the dashboard and API, owner only, with secure delete |
| Logging | No submitted text or score is logged. One handler logged an error's text, which can repeat the prompt | FIXED |
| Secrets | `.env` ignored, pattern scan of the tree | PASS |
| Accounts | Owner checks in one middleware, same answer for a missing case and someone else's | PASS, existing tests |

## Known and left

| Risk | Why it is left |
|---|---|
| `torch` 2.6 and `transformers` 4.57: advisories about untrusted checkpoints, `Trainer`, remote code and `save_pretrained` | The app loads only pinned or hash-checked safetensors with local files, and trains nothing. Moving to `transformers` 5 changes the tokenizer stack and would need every score re-measured |
| `google-generativeai` is end of life | Optional, off without a key, and now off without consent. Its default model is old, so it probably fails over to the local template |
| Signed-out cases are shared by everyone signed out on the server | Since 27 November 2026 another computer is refused unless `AUTH_REQUIRED` is set, so sharing is limited to this computer. Rate limits, an origin check on every change, per-owner watches and account deletion were added then (API_CONTRACTS.md, Accounts) |
| Sign-up says when an email is already registered | Hiding it needs email verification, which needs an email service. Sign-ups are limited to 5 an hour per address |
| Saved cases aren't encrypted at rest | Use disk encryption |
| The model can be fooled by rewording | Measured recall is in EVALUATION.md. No adversarial test beyond padding was run |
