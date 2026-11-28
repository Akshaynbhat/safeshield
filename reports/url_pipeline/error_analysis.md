# Error analysis (Phase 11)

From `evaluation_results.json` (run 2), the app with the classifier fused in, on the test split. Sample URLs are
defanged (`[.]`) and were not opened. Patterns are counted over every error, and the samples are a seeded random draw.

## False positives: genuine URLs read High (724)

| Pattern | Count | Share |
|---|---:|---:|
| Bare domain, no path | 425 | 59% |
| Under 30 characters | 510 | 70% |
| First source PhiUSIIL | 344 | 48% |
| First source ealvaradob | 355 | 49% |
| First source Kaggle | 25 | 3% |
| Ordinary host | 688 | 95% |
| Popular host (the older model's own reading) | 36 | 5% |
| With a sign-in or payment word | 44 | 6% |

Top TLDs: .com 283, .info 52, .net 32, .br 27, .ru 24.
Top domains: lastpass.com 10, unity3d.com 10, 9rank.com 7, websters-online-dictionary.org 7.

Examples: `qandadhd[.]com`, `mamaibeba[.]rs`, `bgmea[.]com[.]bd`, `wesbanco[.]com`, `hostip[.]info`,
`store[.]suitecrm[.]com/addons/google-login`.

**Reading:** most false alarms are short, bare, unfamiliar domains. A character model has little to read in
`mamaibeba.rs`, and the training data's malicious side has many short random-looking domains. PhiUSIIL's genuine half
is almost all bare home pages, so its false-positive rate at High rises from 0.42% to 1.71%.

Some may be label noise. `wesbanco.com` is a real bank; `hostip.info` and `favicon.cc` are long-standing services.
Others (`jacowater12.com`, `gosicur.zh.md`) could be either. No relabelling was done.

**Possible fixes, not made:** domain-age and page checks already exist in the app and would temper a bare-domain High
when they run. A model change (for example, a higher line for bare domains) would have to be chosen on validation.

## False negatives: malicious URLs below Moderate (38,896)

| Pattern | Count | Share |
|---|---:|---:|
| Phishing | 29,781 | 77% |
| Malware | 5,450 | 14% |
| Defacement | 3,664 | 9% |
| Bare domain | 20,706 | 53% |
| Under 30 characters | 25,532 | 66% |
| Ordinary host | 19,684 | 51% |
| Shared platform (older model decides) | 7,904 | 20% |
| Popular host (older model decides) | 7,043 | 18% |
| Short link (can't be judged from the address) | 4,248 | 11% |

Top domains: mixh.jp 3,040, bit.ly 1,968, campaign-archive.com 822, webwave.dev 701, jotform.com 440, beget.tech 424.
By first source: ealvaradob 13,366, Kaggle 9,377, PhishTank 8,301, PhiUSIIL 5,999, URLhaus 1,793.

Examples: `bit[.]ly/2dy7t9p` (standalone 0.983), `2jdch8u[.]blob[.]core[.]windows[.]net` (0.996),
`wxdoxkybhp[.]duckdns[.]org` (0.999), `resume[.]io/r/zgxuebh3f` (0.928), `redcapinforma[.]com` (0.715),
`montgomeryareainspectors[.]com` (0.251).

**Reading:** almost half the misses (49%) are on hosts where the app gives the decision to the older model or to
other checks. Many have a high standalone score: the model would catch them, but on those hosts it would also flag
genuine pages (real sign-in pages on popular domains score 0.99; 18% Moderate false alarms on platforms in validation).
The other half are short, clean-looking ordinary domains with nothing in the address to read.

**Possible fixes, not made:**
- A list of hosting and dynamic-DNS services that issue random subdomains to anyone (duckdns.org, blob.core.windows.net,
  beget.tech, mixh.jp, webwave.dev) would let these count as shared platforms or ordinary hosts with that context.
  `backend/text/host_kind.py` owns this list; adding to it is an app change for its own review.
- Short links need the redirect check (already in the app) to judge the destination.
- Clean-looking malicious domains need domain age, threat lists or the page itself.

## Where the standalone model and the app disagree

At High, the standalone model catches 18,816 more malicious URLs than the app (84,782 against 65,966) and raises 176
more false alarms (900 against 724). Some URLs go the other way: the app reads them High because the older model flags
them on a popular host, while the standalone model doesn't. The long Wikipedia URL in `robustness_tests.md` is one.

The fusion trades 16 points of standalone recall for not flagging genuine pages on popular sites and platforms.

## Calibration errors

ECE on test is 0.010 (validation 0.007). The calibration holds on a test split with 59% malicious URLs, but probabilities
are for that mix, not for a person's inbox. The app shows the score out of 100 and says so.
