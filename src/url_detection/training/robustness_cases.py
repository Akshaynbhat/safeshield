"""Hand-written robustness cases. SYNTHETIC: written here to probe behaviour, not observed in the wild, and never used for
training or reported as real-world performance. Every address uses reserved names (.example, .test, documentation IPs) or
the public homepage of a well-known service.
"""

from __future__ import annotations

# (url, expected: "benign", "malicious" or "no-crash", what it probes)
CASES: list[tuple[str, str, str]] = [
    # Legitimate URLs that use words scams use. Must not be flagged for the words alone.
    ("https://accounts.google.com/signin/v2/identifier", "benign", "real login page of a major provider"),
    ("https://www.paypal.com/signin", "benign", "real payment login"),
    ("https://login.microsoftonline.com/common/oauth2/authorize", "benign", "real enterprise sign-in"),
    ("https://www.amazon.in/ap/signin", "benign", "real retail sign-in"),
    ("https://onlinesbi.sbi/", "benign", "real Indian bank portal"),
    ("https://www.irctc.co.in/nget/train-search", "benign", "real Indian rail booking"),
    ("https://github.com/settings/security", "benign", "real account security page"),
    ("https://support.apple.com/en-in/HT204915", "benign", "real support article"),
    ("https://www.icicibank.com/personal-banking/payments", "benign", "real bank payments page"),
    ("https://example.com/account/verify-email?token=abc123", "benign", "generic verify-email link on a reserved domain"),
    ("https://bit.ly/3xYzAbC", "benign", "shortened link: the address alone can't tell"),
    ("https://en.wikipedia.org/wiki/Phishing_(computer_security)_and_" + "x" * 150, "benign", "very long legitimate URL"),
    ("https://docs.python.org/3/library/urllib.parse.html#url-parsing", "benign", "long technical URL with fragment"),
    # Malicious-looking structures on reserved names.
    ("http://paypal.com.secure-login.verify-account.example/webscr?cmd=_login", "malicious", "brand as a subdomain of another domain"),
    ("http://192.0.2.15/sbi/netbanking/login.php", "malicious", "bank login on a raw IP"),
    ("http://203.0.113.9:8080/bins/mozi.arm7", "malicious", "malware binary on an IP and port"),
    ("http://amaz0n-account-update.test/confirm/billing", "malicious", "digit swap lookalike with account words"),
    ("https://xn--pypal-4ve.example/signin", "malicious", "punycode lookalike"),
    ("http://login.microsoftonline.com.auth-check.example/common/oauth2", "malicious", "real host name as a prefix"),
    ("http://example.test/redirect.php?url=http%3A%2F%2Fevil.example%2Flogin", "malicious", "open redirect to a login page"),
    ("https://secure-kyc-update-sbi.example/aadhaar/verify", "malicious", "Indian KYC scam pattern"),
    ("https://kyc.example/", "malicious", "short clean-looking malicious domain (hard positive)"),
    # Hostile or broken input: must not crash, must give a result or say it can't.
    ("", "no-crash", "empty"),
    ("not a url at all", "no-crash", "plain text"),
    ("javascript:alert(1)", "no-crash", "script scheme"),
    ("http://[::1", "no-crash", "broken IPv6"),
    ("http://" + "a" * 5000 + ".example/", "no-crash", "5,000-character host"),
    ("http://例子.测试/路径?查询=值", "no-crash", "non-Latin host and path"),
    ("http://ex%00ample.com/\x00\x01", "no-crash", "control characters"),
    ("%%%%%%%%%%%%", "no-crash", "only percent signs"),
]
