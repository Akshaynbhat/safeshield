# Architecture

One submission goes through separate checks. Each returns its own evidence. One place combines them. Nothing leaves the server unless the request sets `search_web`.

```
text / link / screenshot / media
   │
   ├─ OCR (RapidOCR) ── is the text readable? ──┐   backend/media/ocr.py, backend/text/message.py
   │                                            │
   ├─ message checks                            │   backend/api/app/scam_records.py
   │    rules (English, Hindi)  scams.py        │
   │    MuRIL classifier        scam_classifier.py (long texts in windows)
   │    score = model + strong rule             │   scam_score.py, fitted by fit_scam_fusion.py
   │    nothing asked? too little?              │   message_evidence.py
   │                                            │
   ├─ link checks (every link is read)          │   backend/text/links.py, backend/api/app/address.py
   │    who runs the host       host_kind.py
   │    lookalike brands        analysis.py, links.py
   │    URL model               url_model.py
   │    threat lists, and with consent redirects, domain age, page
   │
   ├─ media detectors, source search, spread (outside PS-AIML-01)
   │
   └─ overall level             backend/api/app/risk.py ─→ advice  safety.py ─→ API main.py ─→ dashboard
```

## What the overall level means

| Evidence | What it can say | Where |
|---|---|---|
| Confirmed: on a threat list | Critical | `_LISTED` |
| Strong warning sign that the wording agrees with | Critical | `_scam` |
| Two checks that each say High | Critical | `_combine` |
| Wording alone above the measured line, or the URL model on an ordinary domain | High | `wording_high_line`, `address.py` |
| Wording alone below that line, part of a long message, a shared platform, the public fallback model | Moderate at most | `risk.py` |
| A strong warning sign whose wording scores low | Moderate at least | `_scam` |
| Nothing a scam could use in the message | Not counted | `nothing_asked` |
| Short link, ID on a shared platform, unreadable picture, too few words, a check that didn't run | Inconclusive, never Low | `blocks_low` |
| A check that found nothing | Adds nothing | `_combine` |
| The image detector, flagged or not (since 26 November 2026) | Not counted: evidence only. Holds Low at Inconclusive for a picture without a message | `_media` |

The numbers behind each line are in [EVALUATION.md](EVALUATION.md). The scores rank risk. They aren't the chance that a message is a scam.

## Failure behaviour

| What fails | What the user sees |
|---|---|
| Trained weights missing or altered | The public model, named, Moderate at most, with the reason |
| No model at all, or it is busy or too slow | Rules only, never Low |
| OCR missing or unreliable | Inconclusive, with "send a sharper picture or type it in" |
| A live link check fails | Only the address is scored, never Low |
| A module crashes | Reported as unavailable. The rest of the case is kept |
