# Datasets

> Carried over from TrustFeed unchanged. Cache paths below that start `~/.cache/trustfeed` are `local_data/` here.

No message text or link is committed. Scripts, pinned revisions, hashes and labels are. Counts are from 26 November 2026.

## Messages

| Set | Origin and date | Licence | Language and place | Label source | Used for |
|---|---|---|---|---|---|
| IMC 2025 smishing reports (Agarwal et al.) | Public posts of suspicious SMS, 2017 to 2023, masked by the authors | CC BY 4.0 | World. 8,468 rows sent from Indian numbers or plainly Indian | **Read one by one** by one AI assistant, as a report isn't a scam label | Training, test |
| IIIT-Delhi 2011 (Yadav et al.), a public copy | 43 people in India, 2011 | Not stated | English, Romanised Hindi. 1,896 rows | Source's spam / ham | Adverts, chat. Local only |
| `junioralive` india-spam-sms | Contributed, about 2021 to 2024 | MIT | English, Romanised Hindi. 1,804 rows | Source's, 11 corrected after reading | Adverts, chat, scams |
| `paulpriyam` | One person, 2016 to 2018 | Not stated | 162 rows | Source's | Local only |
| PennyWise issues and parser tests | Bank alerts users and developers gave an expense tracker, up to 2026. Values masked, wording real | AGPL-3.0 | 432 rows, Indian banks | All genuine | Bank alerts. Local only |
| scam-shield (IMC 2025 plus Mishra and Soni) | 2017 to 2023 | CC BY 4.0 | World, mostly English | Source's. 835 Indian rows re-read: 547 not scams, 231 scams, 57 unclear | Training. Its validation half, without Indian rows, is the "abroad" development set (822 scams, 463 chats) |
| Ridham115 indian-scam-sms | **LLM-written**, 2026 | CC BY 4.0 | English, Hindi, mixed. 1,580 rows | Generator's, audited by its author | 880 by Gemini models in training. 700 by another generator are a development set. Never counted as real |
| `sidzzz07/scamshield-dataset`, two of its sources only (prepare_scamshield_hf.py) | Synthetic_Tier_C: Indian templates. Indian_Cyber_Scam_Hinglish (ysangam). Collected 2026 | MIT | English, Hindi, Hinglish | Source's, after the policy in the script: adverts labelled scam dropped, stripped and templated rows capped or dropped | **Training only, marked synthetic.** Never measured on. Rows near any evaluation text are left out

**After near-duplicates are merged** (character 3- and 4-grams, 0.62): 4,437 groups, 8,325 rows merged. 893 groups close to the base training data are set aside.

| | Scams | Service | Bank alerts | Adverts | Chat | Devanagari scams |
|---|---:|---:|---:|---:|---:|---:|
| dev: training, tuning, calibration | 54 | 91 | 85 | 631 | 872 | 10 |
| final: read only to judge | 56 | 73 | 106 | 597 | 859 | 8 |

Split by a hash of the group, so no wording is in both halves. Both halves come from the same sources and years, so this measures new wording and **not** new kinds of scam.

### What is weak in them

- **Selection.** Of 446 reports read, 119 (27%) were unclear and left out of both halves. Real messages can't be left out, so the figures are easier than life. What the app says about them is in EVALUATION.md.
- **One annotator**, an AI assistant. [ANNOTATION_GUIDE.md](ANNOTATION_GUIDE.md) is the package for a human one. **No human has labelled anything yet.**
- **Adverts and chat** carry their source's own labels. About 373 were screened by reading, and scam-like adverts may remain.
- **Masking.** Links and phones are masked in reported scams and whole in adverts. Facts about them can't be fitted on real messages.
- **Age.** Reports end in 2023. IMC 2025 gives no usable date per message, so results by period can't be reported.
- **Few.** 56 scams in the test, so a recall of 86% could be 74% to 93%.

### Searched for and not found (26 November 2026)

Real Indian messages from 2024 to 2026 that may be downloaded. Looked for in papers (IMC 2025, NLPAICS 2026, SmishTank, the 2026 systematic review), Hugging Face, GitHub, IEEE DataPort, government portals (Chakshu, 1930, PIB Fact Check, DLT templates). The NLPAICS 2026 set is proprietary, SmishTank isn't Indian, RevisedIndian (2018) has no download we found, IEEE DataPort needs a subscription, and Chakshu and 1930 publish no messages. Of 25 public warnings tried, 23 could be read and **5 quoted an actual message**: too few for a rate, so they are spot checks only. Rejected as synthetic or of unclear origin: `anmolshrivastav`, `karanverma19`, `carnageiron`, `sidzzz07` (as real data; two of its synthetic sources are used for training only, above), `haxrits`, `Yash1072006`, `kakarot700`, the Tanglish set, `CloveAI`.

## Links

| Set | Origin and date | Licence | Rows | Label source |
|---|---|---|---:|---|
| PhreshPhish | Pages, July 2024 to December 2025 | CC BY 4.0 | 650,496 addresses | Source's |
| Common Crawl, November 2026 | Random pages and login pages, `.in` and any | Common Crawl terms | 113,899 | Genuine by origin, not checked one by one |
| PhishTank | Verified reports, 2013 to 25 November 2026 | Free with attribution | 31,748 | Verified by its users |
| Phishing.Database | 25 November 2026 | MIT | 117,626 | Automatic |
| OpenPhish | 25 November 2026 | Free feed terms | 291 | Never trained on |

Split by registered domain: 558,498 training, 83,347 validation, 272,215 locked. Short links and shared platforms are left out of training, because feeds list only the bad ones.

**Shortcuts found in them and removed:** closing slashes (crawls write them, feeds don't), genuine front pages missing from crawls, `.in` and login words tied to one label, and short codes on short domains (81 genuine against 2,028 phishing, as crawls don't keep short links). Not checked for others.
