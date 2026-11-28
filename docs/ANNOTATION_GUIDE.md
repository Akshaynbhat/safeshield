# Labelling messages: guide for a second annotator

> Carried over from TrustFeed.

The app is judged on public reports of suspicious SMS. One AI assistant labelled them, so a mistake of its kind is in every figure. Two people labelling the same rows on their own, without seeing its labels, would show how far the figures can be trusted.

**Status: not done. No human has labelled these rows yet.**

## What to do

1. Make the sheet: `python -m backend.text.annotation export --set final`. It is written to `local_data/annotation`, with the labels blank. Keep it off shared drives: the text isn't ours to publish.
2. Work alone. Don't look at `indian_message_labels.json`, at the app's result, or at each other's labels.
3. Fill in one letter per row, and `n` under "sure" when you hesitated. About 200 rows, two hours.
4. Score it: `python -m backend.text.annotation score that_file.csv --who human-1 --write`. Use a name that isn't your own, as it goes into the repository.
5. With two people: `python -m backend.text.annotation agree human-1 human-2`, then settle the disagreements together and change `indian_message_labels.json`. Re-run `collect_indian_messages`, `run_scam_real_eval` and `run_app_eval` with a new label, and keep the old figures.

## Labels

| Letter | Meaning | Decide by |
|---|---|---|
| `s` | Scam: someone lying about who they are or what they offer, to get money, codes, details, an app installed, or a reply they will use | What it asks for and whether the story can be true. A real company's harsh or annoying message isn't a scam |
| `g` | Genuine service or official message: alerts, OTPs, bills, deliveries, reminders, warnings about fraud | It could be sent by the organisation it names, and asks nothing that organisation wouldn't |
| `p` | Advertising, wanted or not, including loans, games and betting by a named company | It sells something and says who sells it |
| `c` | Personal chat | One person writing to another |
| `x` | Unclear from the text alone | Two sensible people could differ, or the text is too short or cut |

## Hard cases

- **Links and phones are masked** (`<URL>`, `<PHONE_NUMBER>`), so you can't check them. Judge the rest. If only the link could decide, use `x`.
- **Reports are often complaints.** Someone posting their bank's real message to complain is `g`, however angry the post was.
- **Loan, rummy and betting adverts** are `p` when a company is named and nothing is claimed about you. "You have won", "your loan of Rs 5 lakh is approved, pay the fee" are `s`.
- **Debt collectors' threats** are `s` when they claim to be police or a court, and `x` otherwise.
- **Don't guess from how common it is.** Judge this message.

## What agreement would mean

Cohen's kappa on scam or not, where both annotators were clear: above 0.8 the test can carry the claims made from it. From 0.6 to 0.8 read its figures as rough. Below 0.6 the labels need a better definition before any figure is quoted. These lines are the usual convention (Landis and Koch) and weren't fitted to this data.
