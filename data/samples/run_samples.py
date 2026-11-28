"""Write the synthetic sample files and check each against what it should do. Stays offline.

    python data/samples/run_samples.py

Everything here is invented. Links use the reserved .example ending, so none can reach a real
site. These samples test that the app works. They say nothing about its accuracy.
"""

import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parents[1]))
os.environ["CASE_STORE_PATH"] = str(Path(tempfile.mkdtemp()) / "samples.db")

# name, text, link, expected overall_risk
CASES = [
    ("job_scam", "Pay a registration fee of Rs 500 to get this work from home job. Send your OTP now.", None, ("high", "critical")),
    ("prize_scam", "You have won a lottery! Click here to claim your prize and share your bank details today.", None, ("high", "critical")),
    ("investment_scam", "Guaranteed returns! Double your money in 7 days. Send your investment to my UPI now.", None, ("high", "critical")),
    ("scam_and_lookalike", "Your account is blocked. Send your OTP now to verify your account.", "https://paypa1.example/login", "critical"),
    ("lookalike_only", None, "https://secure-paypal.example/", "high"),
    ("plain_notice", "The library opens at nine on weekdays.", None, "low"),
    ("plain_with_link", "The town meeting is on Tuesday evening.", "https://town-notices.example/meeting", "low"),
    ("conspiracy_language", "Officials are hiding the truth about this. Share this now!", None, "inconclusive"),
    ("health_language", "This miracle cure cures cancer in three days.", None, "inconclusive"),
    ("inconsistent_figures", "The fire killed 50 people in the market on 3 March 2024. The fire killed 200 people in the market on 3 March 2024.", None, "inconclusive"),
    ("hindi_urgency", "यह संदेश तुरंत सबको भेजें।", None, "inconclusive"),
]
LINKS = [
    ("https://paypa1.example/signin", "paypal", "strong"),
    ("https://arnazon.example/", "amazon", "strong"),
    ("https://gooogle.example/", "google", "strong"),
    ("https://netflix-billing.example/", "netflix", "strong"),
    ("https://sbi-kyc-update.example/", "sbi", "strong"),
    ("https://paypal.com.account-check.example/", "paypal", "strong"),
    ("https://paypal.example.org/", "paypal", "weak"),
    ("https://amazon-rainforest.example/", "amazon", "weak"),
    ("https://town-notices.example/", None, None),
    ("https://www.paypal.com/signin", None, None),
    ("https://onlinesbi.sbi/", None, None),
]


def write_files():
    (HERE / "cases.json").write_text(json.dumps([{"name": n, "text": t, "url": u, "expected_risk": r} for n, t, u, r in CASES], ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
    (HERE / "links.json").write_text(json.dumps([{"url": u, "brand": b, "strength": s} for u, b, s in LINKS], indent=1), encoding="utf-8", newline="\n")


def main():
    from fastapi.testclient import TestClient

    from backend.api.app import review
    from backend.api.app.main import app

    # Measures the automated checks, which reviewers see before review (review.evaluation_run).
    review.evaluation_run()
    from backend.text.links import find_lookalike

    write_files()
    misses = total = 0

    def report(kind, name, got, want):
        nonlocal misses, total
        total += 1
        misses += not (got in want if isinstance(want, tuple) and kind == "case" else got == want)
        print(f"{'ok  ' if (got in want if isinstance(want, tuple) and kind == "case" else got == want) else 'MISS'} {kind:12} {name[:44]:44} got={got} want={want}")

    client = TestClient(app)
    for name, text, url, want in CASES:
        report("case", name, client.post("/api/cases/analyze", json={"text": text, "url": url}).json()["overall_risk"], want)
    for url, brand, strength in LINKS:
        found = find_lookalike(url.split("/")[2])
        report("link", url, (found.brand, found.strength), (brand, strength))
    print(f"{total - misses} of {total} behaved as expected")


if __name__ == "__main__":
    main()
