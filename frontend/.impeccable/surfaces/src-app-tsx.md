---
version: 1
slug: "src-app-tsx"
primary_target: "src/App.tsx"
related_targets: ["src/case/CaseFile.tsx","src/pages/Home.tsx"]
---

# Surface: SafeShield app (check, result, history, dashboards, admin)

Mode: operate. Audience: everyday phone users in India checking a message or link (primary); admins and judges (secondary).
Job: paste a message or link, read the verdict and why in seconds, know what to do; open detail only on request.
Constraints: PRODUCT.md. Brief outputs always visible on a result: category, risk score, suspicious phrases and link
indicators, explanation; history and dashboard. Everything else behind labelled disclosure buttons.
Scene: a worried person on a phone in daylight, at home or on the move; so a light, calm ground.

## Direction contract

THESIS: Every check comes back "checked and stamped", like a letter through the post office: one clear postmark verdict and a short note, not a forensic report. Refuses the category default of a dark security dashboard with gauges and five competing panels.
OWN-WORLD: Inland-letter blue ground (pale blue paper tint), deep postal-blue header rail, white sheet surfaces with hairline blue rules, postal red ink only for danger, saffron for caution, India Post green for safe, slate for "can't tell". Sturdy grotesk (Archivo, condensed width for stamp lettering) with Atkinson Hyperlegible for reading. Square-ish 6px corners, soft offset shadows, no glow.
STORY: The user pastes a message, gets one stamped verdict with a score out of 100, reads two or three plain reasons and what to do, sees the exact suspicious words and link signs, and can open "More details" sections if curious. They leave knowing whether to act.
FIRST VIEWPORT: Top: postal-blue rail with SafeShield wordmark and nav. Result page: a white "letter" sheet; left the circular postmark stamp (verdict word in the centre, "SAFESHIELD · CHECKED" round the ring, date below), right the plain-word verdict as the heading, score "72 / 100" with a five-segment scale, 2-3 reasons, and a boxed "What to do" line. Directly below: "Suspicious words found" chips and "Link signs" list. Then labelled disclosure rows (How we decided, Message check, Link check, AI reading, Technical). Feedback at the end.
FORM: postal stationery world; candidate 5 of 7 on my ordered list (assigned by the roll); seed: f4ec64a77834c02f. Signature move: the postmark stamp verdict.
FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
