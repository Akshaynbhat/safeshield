# EVAL-H: Unified risk fusion

*Section 2 was written before any test in this track ran. The rest was written after.*

## 2. Acceptance criteria, set in advance

| Test group | PASS when | Why |
|---|---|---|
| A strong signal from one check (scam text, phishing link) | The level is at least that check's level, whatever the other checks say | A quiet check must not hide a loud one (`risk._combine`) |
| A genuine link next to a scam message | Still High or above, and trust not raised above 50 | A real link doesn't make a scam safe |
| Several links | One judged, the riskiest; the others noted | `main._message_link` |
| The same evidence twice (the link typed and in the text; the text typed and in the picture) | Counted once: one link component, no duplicate signs, and the level no higher than once | No double counting |
| Unscored evidence (claims, inconsistencies, phrase list, spread) | Never raises the level; may stop Low | The design, and API_CONTRACTS.md |
| A check missing, failing or timing out | Never Low, and named in the reasons; the rest of the case kept | Missing evidence isn't evidence of safety |
| Media against web provenance | Each rule in `risk._apply_sources` decides as documented | Design |
| High risk against incomplete evidence | A sure case reads High or Critical; an incomplete one reads Inconclusive, never High | The project rule |
| Consistency | Every case: overall level = unified level; the explanation's first check is the scam check when there is text; the report recomputes the stored score; the PDF renders | The E1 to E3 fixes |

## 1, 3. What was tested and how

The API ran with the real fine-tuned model, the URL and host models, and the media detector. Outside search was off, except in H09, where the public-post trace, short-link expansion and live link check were replaced so that nothing left the machine. H06 and H07 call `risk.build_unified_risk` directly, because a detector vote with web provenance and contradicted claims can't be produced offline.

Every API case also had its explanation, its report JSON and its PDF checked for agreement. 18 cases, AI-synthetic and generated.

## 4. Results

| ID | Scenario | Result | Status |
|---|---|---|---|
| H01 | Scam text with the bank's own link | Critical, trust 0.31. The clean link didn't raise trust | PASS |
| H02 | Ordinary text with a phishing link | High, from the link | PASS |
| H03 | Scam text with three links | Critical. The riskiest was judged, and "2 more links" noted | PASS |
| H04 | Genuine message with "urgent" | Inconclusive (the phrase list stops Low) | PASS |
| H05 | AI-tagged picture with ordinary text | Moderate, from the media | PASS |
| H06-a/b/c | Detector vote against web provenance | Dated before 2022 → web decides, Low with trust 93. Pages calling it fake → High. Widely published with detectors flagging → disputed, Moderate | PASS |
| H07 | Three contradicted claims, nothing else | Not counted, Inconclusive | PASS |
| H08 | Scam model times out | Ordinary text: Inconclusive with the reason. Scam text: High from the rules | PASS |
| H09 | Live link check fails | Inconclusive, live_failed set, case kept | PASS |
| H11-a | Same link typed and in the text | Same level and score as once | PASS |
| H11-b | Same scam typed and in its screenshot | One sign, not one per channel | PASS |
| **H12** | Media analysis crashes on an upload with scam text | **HTTP 500: the whole case, the text included, is lost** | **FAIL** |
| H13-a | Sure case | Critical | PASS |
| H13-b | "hi" and a blank picture | Inconclusive | PASS |
| **H13-c** | "Please call me back regarding your account as soon as possible." | **High**, from wording alone (0.75 after the cap) | **FAIL** |

Consistency held in every case. The overall level equalled the unified level, explanations led with the scam check, reports recomputed the stored score, and every PDF rendered.

## 6. Causes

- **H12:** `main._analyze_upload` doesn't contain a crash in `analyze_media`. Link checks and traces are each wrapped, but the media path isn't.
- **H13-c:** the cause is the one in EVAL-A: the model's wording score passes the measured High line with nothing in the message to check.

## 13. Assessment

| Dimension | Verdict |
|---|---|
| Combining evidence, double counting, unscored evidence | PASS |
| Missing and failing checks | PASS for text and link checks. FAIL for a media crash |
| Telling high risk from incomplete evidence | PARTIAL. Incomplete technical evidence reads Inconclusive, but vague wording reads High |
| Consistency across case, explanation, report and PDF | PASS |

Reproduce: `.venv312/Scripts/python -m evaluation.stress.eval_fusion`
