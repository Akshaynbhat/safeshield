# Acceptance matrix, 26 November 2026

Lines were set by what a person can live with, and written down before the final reading where a choice depended on them (marked †). Others are stated here for the first time, so treat them as proposals. PASS means measured and met, FAIL measured and not met, BLOCKED couldn't be measured.

| Requirement | Line | Measured | Verdict |
|---|---|---|---|
| Scams flagged, real Indian messages, unseen wording | 85% at Moderate or above, lower end of the interval above 75% | 91% [81 to 96] on `55e03ca`, not re-measured on current code. 85% when reports first left out as unclear are added | PASS, on old reports |
| Scams flagged, 2024 to 2026 | 85% | 4 of 5 documented messages. No dataset | **BLOCKED** |
| Genuine messages reading High † | at most 10% of every kind | Service 10%, alerts 1%, adverts 6%, chat 2% | PASS. Service's interval reaches 19% |
| Genuine messages reading Moderate or above | at most 20% of every kind | Service **30%**, adverts 17%, chat 4%, alerts 3% | **FAIL** |
| Genuine Hindi messages reading Moderate or above | at most 20% | **53%** of 19 | **FAIL** |
| Hindi scams flagged | 85% | 7 of 8 real. LLM-written: 32 of 40 | BLOCKED: too few real ones |
| Genuine links reading High † | at most 1% of every kind of page | 0 to 0.4%. 0.7 to 1.4% on outside collections | PASS at home, narrow miss outside |
| Phishing links reading High, ordinary domains | 60% by address alone | 71% recent, 60% `.in` | PASS |
| Phishing on shared platforms | flagged Moderate or above in half | 55% (PhishTank), 68% of OpenPhish | PASS, and Low for 31% of OpenPhish |
| Score ranks no worse than the model alone | PR-AUC within 0.02 | 0.717 against 0.730 | PASS (was 0.51 against 0.73) |
| Calibration | calibration error under 0.10 on real messages | 0.13 overall, 0.15 message score, on `55e03ca` | **FAIL**: scores read too high where scams are rare, and the app says so |
| Explanations | Every flagged result names rules, links, or the sentences the model scored high | 52 running-app checks | PASS |
| Unreadable input never reads Low | 0 scams read Low when the text is marked unreliable | Holds by design and in tests | PASS |
| English screenshots | Same verdict as typed | Clean, dark, compressed, several messages: 0 of 20 scams Low. 360 px wide: 2 of 20 | PASS |
| Hindi screenshots | Read | Can't be read. Inconclusive, with advice | **FAIL**, handled safely |
| Photos of screens | Measured | None available | **BLOCKED** |
| End to end | All workflows and errors | 52 of 52 in the running app | PASS |
| Regression | All suites | See IMPLEMENTATION_STATUS.md | PASS |
| Processor only | Under 1 s a message, under 2 GB | 30 to 44 ms, 1.9 GB, 4 s to start | PASS, little room on memory |
| Model portability | Verified move to another folder, refusal of anything else | Packed, installed and scored the same | PASS. Not tried on a second computer |
| Security | Reviewed, no known high risk in reach | SECURITY.md | PASS with listed exceptions |
| Labels checked by people | Kappa above 0.8 between two people | Package ready, **no human yet** | **BLOCKED** |

**Ready for:** a demonstration, and careful use by one person on their own machine, with the app's own wording that a result is a signal.
**Not ready for:** acting on messages without a person, a public service, or any claim about today's scams in India.
