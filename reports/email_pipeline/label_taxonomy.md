# Email label taxonomy

Every message keeps its source, original label and record (`data/processed/email/messages.parquet`: `source`,
`sub_source`, `original_label`, `record`).

| Label | Meaning | Sources | Used for |
|---|---|---|---|
| phishing | Tries to steal credentials, money or personal data by impersonation | Nazario phishing corpus (hand-classified by its author, CC-BY-4.0) | Training, validation, test |
| legitimate | Ordinary mail a person meant to receive | SpamAssassin easy and hard ham; a sample of the Enron corpus | Training, validation, test |
| spam | Unsolicited bulk mail | SpamAssassin spam; Ling-Spam spam | Evaluation only |

## Spam is not phishing

Spam is advertising. Phishing impersonates someone to steal. Some spam is also phishing, but the corpora don't say which.
Labelling spam as phishing would teach the model that every advert is an attack. Labelling it legitimate would teach the
opposite, and much of it is fraudulent. So spam is in neither training class. It is scored as its own set, to show how
the model treats it: at High, 37% of SpamAssassin spam reads as phishing.

The curated dataset (`PhishingEmailCuratedDatasets_Cleaned`) labels TREC and CEAS spam as "phishing". That is one reason
it isn't used (see `dataset_inventory.md`).

## Edge cases

| Case | Decision | Why |
|---|---|---|
| Nazario "DON'T DELETE THIS MESSAGE -- FOLDER INTERNAL DATA" (8) | Dropped | A mail-folder housekeeping record, not an email |
| Fewer than 3 words after parsing (53) | Dropped | Nothing to read |
| The same masked text under two labels | Excluded and counted | None were found |
| Enron mail | Legitimate, as published | Some received mail in an office mailbox may be spam. That label noise is accepted, not corrected by guesswork |
| SpamAssassin hard ham (`hard_ham`) | Legitimate | Its corpus's own label. Kept as a named hard-negative subset |
| Ling-Spam | Cross-corpus check only | Pre-processed (lower case, tokens split), so its style differs from every training source |
