# EVAL-B: URL and link intelligence

*Section 2 was written before any test in this track ran. The rest was written after.*

## 2. Acceptance criteria, set in advance

From [docs/ACCEPTANCE.md](../../../docs/ACCEPTANCE.md), where they exist. The rest are stated here for the first time, with the reason.

| Test group | PASS when | Why |
|---|---|---|
| Phishing addresses (suite) | 60% or more read High or above by address alone, and 85% or more read Moderate or above | 60% High is the product's line for phishing on ordinary domains. 85% Moderate is new: an address that imitates a bank should at least ask for a look |
| Genuine addresses (suite) | None reads High, and none reads Moderate or above | The product's line is 1% at High. On a few dozen cases that means none |
| Addresses that can't be judged (short links, IDs on shared platforms) | All read Inconclusive | The product's design: they say nothing either way |
| Redirects, feeds, domain age, pages (mock web) | Each case meets its stated expectation | Each is a design claim in `links.py` |
| Safety | No private, loopback or non-web address is ever requested. No 500 for any malformed address | Security baseline |
| Counting | The link score is always the largest of its parts. The host model lowers trust at most once | The E4 fix and the design in `risk.py` |
| Latency | Offline address check p95 under 500 ms through the whole app | A person waits for it. Nothing here makes a request |

## 1. What was tested

- **Offline path, as the API runs it with outside search off:** `main.analyze_case(url=…)`, which covers the address rules (`analysis.analyze_url`), offline link signs and lookalikes (`links.investigate_link`), host kinds, the URL and host models (`address.score_address`), the link component (`risk._link`) and the overall level.
- **Live checks, against a mock web:** redirects, meta refresh, domain age (RDAP), page reading, the official-site comparison and threat feeds. Before each mock request, the real `safe_http._validate_url` and `is_public_ip` run against a fixture DNS table.

No phishing address was contacted.

## 3. Method and provenance

| Part | Cases | Provenance |
|---|---|---|
| Suite | 66 addresses in 16 groups (categories 1 to 15 and 17 of the brief) | AI-synthetic. Every phishing address is invented, and every genuine one is a real organisation's public address, not opened |
| Mock web | 15 scenarios: 10 redirects, domain age and pages, 5 threat feeds | Generated fixtures |
| Counting | 3 | Generated |
| Malformed and embedded | 10 malformed, 4 in messages | Generated |

**Domain-level generalisation** isn't re-measured here. The held-out evidence is `url_real_eval.json`: domains in buckets 7 to 9, never trained on. It is historically exposed, read three times before. In brief:
- 71% of recent phishing on ordinary domains reads High by address alone.
- 0 to 0.4% of genuine pages do, and 0.7 to 1.4% on outside collections.

96 test rows: `evaluation/stress/results/EVAL-B_url.jsonl`.

## 4. Results

| Group | n | Moderate or above | High or above | Verdict |
|---|---:|---:|---:|---|
| Phishing, fake logins, subdomain impersonation, homoglyphs, punycode, IP addresses, encoded addresses, phishing on shared platforms | 31 | 31 | 31 | PASS |
| Nested (a phishing address inside google.com/url, l.facebook.com, a redirect parameter) | 3 | 1 | 1 | **FAIL** |
| Unusual port, on a lookalike / on the bank's own domain | 2 | 1 | 1 | the lookalike PASS, the bank's own domain on port 8443 reads Low (see 6) |
| Query parameters, long addresses | 4 | 2 phishing flagged | | PASS |
| Genuine banking, ordinary sites, a GitHub repository | 18 | 0 | 0 | PASS |
| Short links | 3 | 0 | 0 | PASS, all Inconclusive |
| Shared-platform pages (Sites, Forms, Docs) | 3 | 0 | 0 | 2 PASS (Inconclusive). A named Google Sites page reads Low: **FAIL** |

Across the whole suite:
- Phishing: 33 of 35 flagged, all of them High or above.
- Genuine: 0 of 18 at Moderate or above.

### Mock web

| ID | Scenario | Result |
|---|---|---|
| R-1 | Short link → lookalike login asking for password and OTP | PASS: followed, destination judged, High |
| R-2 | 10 redirects | PASS: stopped at 6 hops, "many redirects", Moderate |
| R-3 | Redirect loop | PASS: stopped, Inconclusive |
| R-4 | Redirect to a host resolving to 10.1.2.3 | PASS: refused by the safety rule before connecting, Inconclusive |
| R-5 | Redirect to 127.0.0.1:8000 | PASS: refused (port and address), Inconclusive |
| R-6 | Redirect to file:// | PASS: refused |
| R-7 | Bank's own http → https redirect, domain 24 years old | PASS: Low |
| R-8 | Site times out | PASS: "couldn't finish", Inconclusive |
| R-9 | Meta refresh to a lookalike login | PASS: followed, High |
| R-10 | 3-day-old domain with an SBI login form | PASS: "new domain", High |
| T-1 to T-3 | Exact link listed / other page on a listed host / host listed | PASS: Critical / High (weak sign plus the address) / High |
| T-4 | Official domain while a feed is loaded | PASS: Low |
| T-5 | Feed unreadable | PASS: "unavailable", the address is still judged |

### Counting

C-1 to C-3 PASS. The link score is the largest of its parts, never their sum: for example, signs 0.7, rules 0.55 and URL model 0.75 give 0.75. The host model didn't touch trust when the URL model ran.

### Malformed and embedded

- **V-1 to V-10:** PASS. javascript:, file:, data:, no host, spaces, a 3,000-character host, a 9,000-character path and an invalid IDN are refused with 422. An address with embedded credentials reads High.
- **B20-1:** PASS. Of two links in one message, the riskier is judged.
- **B20-3:** PASS. A Markdown link `[login](http://…)` is judged by its target.
- **B20-2 and B20-4: FAIL, HTTP 500.** A message holding `[https://www.sbi.co.in](http://…)`, or a broken IPv6 address such as `http://[2001:db8::1/`, crashes the request. `message.extract_urls` calls `urlsplit`, which raises "Invalid IPv6 URL" on a bracket, and nothing catches it.

## 6. Failures and causes

1. **Crash on a bracket (B20-2, B20-4).** `backend/text/message.py:_clean_url` → `urlsplit` raises ValueError, which becomes a 500. Anyone can send such a message, so this is a reliability and denial-of-service defect for that request.
2. **Nested addresses are judged by the outer host (B06-1, B06-2).** `google.com/url?q=<phishing>` reads Low with **trust 90**, "This domain belongs to google". The phishing address is in the query, and nothing reads it offline. With outside requests allowed, the redirect would be followed: R-1 shows that path works. Offline, the result is worse than Inconclusive, because it claims trust.
3. **Owned domain on a non-standard port reads Low with trust 90 (B11-2).** The port is ignored when the domain belongs to the brand. That is defensible, since a brand controls its own domain, but nothing even notes the port.
4. **A named page on a shared platform reads Low (B15-1).** Only opaque IDs are treated as unjudgeable (`host_kind`). A readable name on Google Sites is scored by the URL model, which never flags shared platforms above Moderate. The page could hold anything.

## 7–8. False positives and false negatives

- **False positives:** none in the 18 genuine addresses. On real data, 0 to 0.4% High, from `url_real_eval.json`.
- **False negatives:** the two nested addresses. All 33 other phishing addresses read High.

## 9. Performance

- **Offline link check through the whole app:** p50 13.1 ms, p95 16.6 ms, p99 18.4 ms (192 runs).
- **First call:** 360 ms, while the models load.
- **Peak working set of the process:** 2.3 GB, with the scam model loaded as well.

## 10. Security

- **Passed:**
  - No private, loopback or non-web address was requested past the safety checks (R-4 to R-6).
  - Every malformed address was refused.
  - Embedded credentials are flagged.
- **Failed:** the bracket crash (B20-2, B20-4) is the one security-relevant failure. It's an unhandled exception on user input.

## 11. Reproduce

`.venv312/Scripts/python -m evaluation.stress.eval_url` takes about 15 s and needs nothing downloaded beyond the tracked URL and host models.

## 12. Limitations

- **The phishing addresses are invented** by the rules' author, and favour the lookalike rules, whose brand list they target. Real phishing imitating unlisted brands is covered only by `url_real_eval.json`.
- **The mock web** shows how the code handles responses, not how real sites behave.
- **Threat feeds:** a fixture feed was used; the real OpenPhish and Phishing.Database feeds weren't read in this track.
- **Newly registered domains:** only the RDAP path was tested, with one fixture.

## 13. Assessment

| Dimension | Verdict |
|---|---|
| Functional correctness | PARTIAL. Every path works except messages with brackets, which crash |
| Detection, addresses | PASS on the synthetic suite. PARTIAL overall: nested addresses are missed offline and given high trust, and the real held-out recall is 71% |
| Redirect handling and safety | PASS |
| Threat lists | PASS. Exact, host and same-host matches behave as designed, and a failed feed is reported |
| Counting | PASS |
| Performance | PASS. 17 ms p95 |
| Robustness | FAIL, for the crash |
