# Instructions for coding agents

This project answers problem AI-PS01 (docs/PROBLEM_STATEMENT.md): scam, phishing and fraud detection for messages,
emails and URLs. It is separate from TrustFeed and TruthTrace; where another instruction file disagrees, follow this one.

- Don't commit, push, merge, switch branches or add a remote unless the user asks.
- Never commit `local_data/`, `.env`, `*.db`, model weights or message text.
- Don't tune against or rerun the final evaluation sets. Use the development split.
- Figures in docs/EVALUATION.md describe earlier code. Don't quote them as this code's accuracy.
- Results are signals, not proof. An unmeasured or unfinished check never reads as Safe or Low.
- Never open a suspicious link while testing. Use invented `.example` addresses.
- Checks: `.venv312\Scripts\python -m pytest backend/api/tests backend/text -q`, `python -m ruff check backend`,
  `python -m pyright`, and `npm --prefix frontend run check`.
