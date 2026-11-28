# Sample data for testing

Everything here is **invented**. Links use the reserved `.example` ending, so they can't reach a real site. These samples
show whether the app works. They say nothing about its accuracy.

From the repository root, this rewrites the files and compares each sample with its expected result. It stays offline:

```powershell
.venv312\Scripts\python data/samples/run_samples.py
```

| File | Tests | How to use it |
|---|---|---|
| `cases.json` | Scam signs, unified risk, language rules, inconsistencies, Hindi | Paste `text` and `url` into the Check page, and compare with `expected_risk` |
| `links.json` | Lookalike domains, and real brand domains that must not be flagged | Paste a `url` into the link box |

Leave the live-link box unticked for these. `links.json` has two real domains, and ticking it would open them.
