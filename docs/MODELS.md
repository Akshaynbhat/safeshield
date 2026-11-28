# Models

> Carried over from TrustFeed unchanged.

| | Message model | Link model |
|---|---|---|
| What | `google/muril-base-cased`, fine-tuned here as scam or not | Logistic regression on hashed pieces of the address (2^20 weights) |
| File | 475 MB, not in the repository. SHA-256 `347ce44b…`, all six files listed in `scam_model_finetune.json` | `url_model.npz`, in the repository |
| Trained on | 21,775 messages from scam-shield after relabelling, 880 LLM-written, 1,733 real Indian. 2 epochs | 558,498 links in the training split, sampled and weighted |
| Reads | 128 tokens, so longer messages also in windows of 64 | The address only |
| Doesn't see | Links, phones and numbers (masked) | The page, the domain's age |
| Turned into a level by | `scam_score.py`: model + strong rule. High above 0.92 by wording alone | Lines by kind of host. High at most |
| Known faults | Flags 30% of genuine service messages Moderate or above, half of genuine Hindi ones. Misses reward-points and some telecom scams. Weaker on LLM-written English than the model it replaced | Blind to short links and IDs on shared platforms, which are reported as such. Weak on bare `.in` domains |
| Fallback | Public `rasheq/scam-shield-distilbert`, named in the result, Moderate at most | Address rules and lookalikes |

**Decisions, with the evidence for each**

| Decision | Evidence |
|---|---|
| Keep the MuRIL weights, 2 epochs | Three-fold log loss 0.282 against 0.293 for 4 epochs |
| Score = model + strong rule. Seven other facts dropped | Log loss 0.31 against 0.35. PR-AUC on real messages 0.61 against 0.40. They were masked in scams and whole in adverts |
| A line for High by wording, 0.92 | The lowest at which at most 10% of genuine messages of each kind reach it, on development data |
| Checks that found nothing add nothing. Critical needs a sure check or two High ones | 30 of 631 adverts read Critical before, 1 after |
| Short codes on short domains can't be judged | 81 genuine and 2,028 phishing in training: the model had learned the shape |
| Windows for long messages, Moderate at most | Padded scams caught 38% to 76%. Uncapped, service false alarms rose from 22% to 30% |
| Hindi and `.apk` rules | 0 of 1,679 real genuine development messages. Typed Hindi scams reading Low: 16 of 40 to 8 |
| Wording with nothing to act on isn't counted | 0 of 54 real scams, 70% of real chats |
| No new model, no weight editing | No gap that a model is shown to close |

**To move the message model:** `python -m backend.text pack-scam-classifier m.zip`, copy it, `install-scam-classifier m.zip`, `check-scam-classifier`. Publishing the weights needs a decision: some training text has no stated licence or is AGPL.
