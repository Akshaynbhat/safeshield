# UPI payment-request rules

Added 29 November 2026. Code: `backend/text/payments.py`, called from `find_signs` in `backend/text/scams.py`. Tests:
`backend/text/tests/test_payments.py`, `backend/api/tests/test_payment_requests.py`, `frontend/src/case/PaymentPanel.test.tsx`.

These are fixed rules, not a trained model. Results are signals, not proof. Nothing outside the UPI system can tell
who owns a UPI ID, so a rule can say that a request doesn't fit what it claims, never that a payee is a fraud. The
strongest check is still the user's own: the name their UPI app shows before they pay.

## What is read

| Input | Fields |
|---|---|
| `upi://pay`, `upi://collect`, `upi://mandate` links and QR text | `pa` (payee ID), `pn` (payee name), `am` (amount), `tn` (note), `mc` (merchant code), `sign` (signed QR). These come from the NPCI UPI linking specification. |
| A UPI ID written in a message (`name@handle`) | The handle is checked against the main apps' and banks' handles. An ID on another handle is read only when UPI words are nearby, so `@mentions` and email addresses aren't mistaken for IDs. |
| Collect notices ("has requested ₹500", "approve the request") | The amount is read from nearby text. |

The result page lists each request ("Paying this sends ₹X to ID Y, which calls itself Z") with points to check, and
reminds the user to compare the bank-registered name their app shows.

## Rules

Strong rules mark a message by themselves. A weak rule needs a second sign before the rules call the message a
warning. Context rules are shown with the request and never counted.

| Rule | Strength | Fires when | Basis |
|---|---|---|---|
| `upi_pay_to_receive` | Strong | The message asks you to enter a PIN, scan a QR, approve a request or pay in order to *receive* money, or a request's note promises a refund, prize or cashback. | NPCI UPI Safety Shield: the UPI PIN is only for sending money. RBI public-awareness advisory (2022): receiving money never needs a QR scan or PIN. |
| `upi_collect_link` | Strong | A `upi://collect` link from a personal ID (no merchant code). | NPCI circular of 29 July 2025: person-to-person collect requests stopped from 1 October 2025. |
| `upi_collect_request` | Weak | A written collect notice from someone who isn't a company. | Same NPCI circular. Weak because merchants may still send collect requests. On the development messages, both genuine notices came from companies, which the rule now skips. |
| `upi_merchant_collect` | Context | A collect link with a merchant code. | Allowed after October 2025. Approve it only for a purchase you started. |
| `upi_organisation_name` | Strong | The request names a bank, regulator, government body, brand or "refund desk" (`pn`), but the ID is personal. | NPCI OC-101A (24 April 2025, in force 30 June 2025): apps must show the payee's bank-registered (CBS) name, not the name inside a QR. A typed `pn` is unverified. |
| `upi_organisation_handle` | Strong | The ID itself is dressed up with official words (`sbi.kyc.update@ybl`), without a merchant code. | Banks and government bodies don't collect money through personal UPI IDs (RBI and bank advisories). |
| `upi_authority_payment` | Strong | Money is demanded in the name of the RBI, police, CBI, customs, a court and similar: a "safe account", security deposit, bail or clearance fee, or a command to pay one of them. News reports and third-person sentences don't count. | I4C / MHA advisories (October 2024) on "digital arrest": agencies don't arrest anyone over video calls or take money over UPI. |
| `upi_token_payment` | Weak | A small "verification", "registration" or "activation" payment (₹1 to ₹99) before a job, loan, prize or refund. | RBI and I4C fraud advisories on advance-fee scams. |
| `upi_accidental_credit` | Strong | The sender claims money was sent to you by mistake and asks for it back. | RBI and bank advisories: check your own bank app, not a screenshot or SMS; banks reverse real wrong transfers. |
| `upi_fake_reference` | Strong | A UPI reference or RRN holding `# @ $ & *`, in a message saying payment was made. NEFT/RTGS UTRs aren't read. | NPCI circular (January 2025, in force 1 February 2025): no special characters in UPI transaction IDs. Length isn't checked, because real alerts mask digits. |
| `upi_disconnection` | Strong | Electricity, gas or a connection will be cut "today", "tonight" or "immediately". | Electricity board and police advisories: real disconnections come with written notice. |
| `upi_bank_mobile` | Context | A bank or the RBI is named with a mobile number and "call" or "WhatsApp". | RBI circular of 17 January 2025: banks call customers from 1600xx numbers (service) and 140xx numbers (promotions). This rule is context only: a mobile number in a bank's SMS was usually its own missed-call number (7 of 7 such genuine development messages). |
| `upi_unknown_handle` | Context | The ID's handle isn't on the list of main apps' and banks' handles. | The list (`KNOWN_HANDLES`) is curated by hand and incomplete, because NPCI adds handles often. |

The older phrase rule `payment_handle` (asks for money to a personal handle) now uses the same handle list, and skips
email addresses on those words (`help@paytm.com`). When `pay_to_receive` and `upi_pay_to_receive` both match, only one
is listed.

A sentence that warns ("never", "don't", "beware", "scam", "fraudsters") isn't read as a request, and an ID named only
in a warning isn't checked.

## Measured so far

There is no labelled set of UPI payment scams here, so recall can't be stated. Checks on the development split of the
real messages (`real_messages("dev")`: 1,679 genuine, 54 scams; never the final sets):

- The rules' verdict (`find_signs` assessment) changed for no genuine message.
- One scam message gained a weak sign (`upi_token_payment`).
- The development split holds few UPI scams, so it says little about what the rules catch.

The figures in `docs/EVALUATION.md` describe earlier code and don't include these rules.

## Not done

- QR images aren't decoded yet. A QR's text is read only when it is pasted, or found by OCR in a screenshot.
- There is no live lookup of who owns a UPI ID. Only the user's UPI app can show the bank-registered name.
- Hindi and other languages aren't covered by these rules, apart from "galti se" in the accidental-credit rule.
