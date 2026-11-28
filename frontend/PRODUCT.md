# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Primary: everyday, non-technical people in India who received an SMS, WhatsApp text, email or link and want to know
whether it is a scam before they act. Often on a phone, in a hurry, possibly older, often worried. Their job: paste the
message or link, understand the verdict in seconds, and know what to do next.

Secondary: administrators who verify user feedback, approve training data and run the evaluation; and hackathon judges
reviewing the AI-PS01 brief, usually on a laptop.

## Product Purpose

SafeShield analyses suspicious messages, emails (pasted text) and URLs and returns a risk category (Likely safe,
Suspicious, Potentially fraudulent, or Inconclusive), an explainable risk score, the suspicious phrases and link
indicators behind it, and what to do next. Every check is kept in the user's history and summarised in a dashboard.
Success: a worried user reads the verdict and the reason, and avoids the scam or proceeds with confidence.

## Positioning

Built for Indian scams in English, Hindi, Hinglish and Bangla (MuRIL model, rules, link checks), with a contextual AI
(NVIDIA Nemotron) that reads each message alongside administrator-verified examples, so verified feedback improves the
very next check. Results are signals, not proof, and say so.

## Operating Context

Check page (paste text and/or a link), result page, My results (history), Overview dashboard, What it misses (limits),
Account, and Admin (overview, all results, feedback queue, evaluation, audit log). Local demo: API on port 8010,
dashboard on 5183.

## Capabilities and Constraints

- Brief requirements that must be visible on every result: three-way classification, the suspicious phrases and URL
  indicators found, an explainable risk score, history and a dashboard.
- Everything else (decision steps, model internals, contextual AI reading, claim checks, link details) is secondary and
  must stay available on request.
- An unfinished or unmeasured check never reads as Safe or Low. No result claims a sender is genuine.
- Interface language: English only for now; messages may be in any language.
- Admin-only: evaluation details, wrong cases, feedback verification, audit.

## Brand Commitments

Name shown on screen: SafeShield (replaces the earlier on-screen name TrustFeed).

## Evidence on Hand

Evaluation results come from invented labelled cases (data/samples/evaluation_cases.json) and the dev split; no real
user testimonials, customers or press exist and none may be invented.

## Product Principles

1. The verdict first, in plain words; detail only when asked.
2. Honest uncertainty: signals, not proof; never fake confidence.
3. Calm under worry: the user is often anxious; reassure with clarity, not alarm.
4. Every claim on screen traces to a check the user can open.

## Accessibility & Inclusion

Readable for older and non-technical users on phones: large clear text, high contrast, plain English, no reliance on
colour alone for the verdict, keyboard and screen-reader support.
