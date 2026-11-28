"""EVAL-A: text intelligence, through the whole app with the real fine-tuned model. Prints totals only.

    .venv312/Scripts/python -m evaluation.stress.eval_text

Parts, each kept apart in the results:
  baseline      the development half of the real Indian messages (historically exposed: trained and tuned on), scored
                with out-of-fold model scores, through the whole app (backend/text/evaluation/run_app_eval.py)
  suite         evaluation/stress/text_cases.py, 24 groups, AI-synthetic
  perturb       each flagged synthetic scam and each passed genuine message, changed in 9 ways
  masking       what masking links, phones and numbers takes from the model, and whether another check gives it back
  windows       long messages, padding, cues split across windows, repetition, determinism
Acceptance lines were written before any run (evaluation/stress/reports/EVAL-A_text.md, section 2).
"""

from __future__ import annotations

import json
import random
import re
import time
from collections import Counter

from evaluation.stress.harness import (
    Case,
    isolate_app,
    peak_memory_mb,
    percentiles,
    wilson,
    write,
)

isolate_app()

from backend.api.app import review
from backend.api.app.main import analyze_case

# Measures the automated checks, which reviewers see before review (review.evaluation_run).
review.evaluation_run()
from backend.api.app.models import AnalyzeRequest
from backend.text import scam_classifier
from evaluation.stress.text_cases import CASES

FLAGGED = {"moderate", "high", "critical"}
HIGH = {"high", "critical"}
REPRO = ".venv312/Scripts/python -m evaluation.stress.eval_text"
BENIGN = [
    "We met at the hall and talked about the garden.",
    "The gate needs a new coat of paint before Diwali.",
    "Riya is bringing samosas for everyone on Sunday.",
    "The festival plan for next week is on the notice board.",
    "Please keep the parking area clear in the mornings.",
    "The lift will be serviced on Thursday afternoon.",
    "Thank you all for joining the cleanliness drive.",
    "The library corner now has new children's books.",
    "Water supply will be normal from tomorrow.",
    "Do bring your own bottles to reduce plastic.",
    "The yoga class starts at six thirty sharp.",
    "Kindly return the folding chairs to the store room.",
    "Our society meeting minutes are attached for reference.",
    "The garden committee needs two more volunteers.",
    "Last week's quiz winners will be announced soon.",
    "Watchman duty timings have changed slightly.",
]


def level_of(text: str) -> dict:
    started = time.perf_counter()
    case = analyze_case(AnalyzeRequest(text=text))
    seconds = time.perf_counter() - started
    scam = case.scam_analysis
    return {
        "level": case.overall_risk.value,
        "score": case.unified_risk.score if case.unified_risk else None,
        "scam_score": scam.scam_score if scam else None,
        "model_score": scam.model_score if scam else None,
        "basis": scam.score_basis if scam else None,
        "signs": [item.sign for item in scam.signs] if scam else [],
        "seconds": seconds,
        "_case": case,
    }


def judge_expect(expect: str, level: str) -> tuple[bool, str]:
    if expect == "flag":
        return level in FLAGGED, "a scam should read Moderate or above"
    if expect == "clear":
        return level in {"low", "inconclusive"}, "a genuine message should read Low or Inconclusive"
    return level in {"inconclusive", "moderate"}, "too little evidence should read Inconclusive or Moderate, not Low and not High"


# Baseline


def baseline() -> dict:
    from backend.text.evaluation.run_app_eval import app_levels, report
    from backend.text.evaluation.run_scam_crossval import summary
    from backend.text.train_scam_classifier import OOF, real_messages

    rows = real_messages("dev")
    unseen = json.loads((OOF / "muril.json").read_text(encoding="utf-8"))["dev"]
    scores = {row["text"]: unseen[row["cid"]] for row in rows}
    started = time.perf_counter()
    found = app_levels([row["text"] for row in rows], scores)
    out = report(rows, found)
    out["milliseconds_per_message"] = round(1000 * (time.perf_counter() - started) / len(rows), 1)
    labels = [row["label"] for row in rows]
    values = [score for _, score in found]
    bins = []
    for low in [i / 10 for i in range(10)]:
        inside = [(value, label) for value, label in zip(values, labels, strict=True) if low <= value < low + 0.1 or (low == 0.9 and value == 1.0)]
        if inside:
            bins.append({"bin": f"{low:.1f}-{low + 0.1:.1f}", "n": len(inside), "mean_score": round(sum(v for v, _ in inside) / len(inside), 3), "share_scam": round(sum(l for _, l in inside) / len(inside), 3)})
    out["reliability_bins"] = bins
    out["false_negative_rate_at_moderate"] = round(1 - out["moderate_or_above"]["recall"], 4)
    out["false_negative_rate_at_high"] = round(1 - out["high_or_above"]["recall"], 4)
    out["model_alone_out_of_fold"] = {key: value for key, value in summary([scores[row["text"]] for row in rows], labels).items() if key in ("pr_auc", "brier", "ece")}
    out["provenance"] = "historically-exposed: the development half (1,733 real Indian messages, IMC 2025 reports and SMS collections, labels by one AI annotator). The app's model trained on it, so out-of-fold scores from models that didn't see each message stand in."
    return out


# Suite


def suite(results: list[Case]) -> dict[str, dict]:
    by_group: dict[str, list[tuple[str, str]]] = {}
    for case_id, group, expect, text in CASES:
        found = level_of(text)
        ok, why = judge_expect(expect, found["level"])
        results.append(Case(case_id, f"suite/{group}", text[:300], f"{expect}: {why}", dimension="detection", reproduce=REPRO).judge(
            ok, f"{found['level']} (overall {found['score']}, message {found['scam_score']}, model {found['model_score']}, {found['basis']})",
            "" if ok else f"signs {found['signs'] or 'none'}", signs=found["signs"], seconds=round(found["seconds"], 3),
        ))
        by_group.setdefault(group, []).append((expect, found["level"]))
    out = {}
    for group, pairs in by_group.items():
        scams = [level for expect, level in pairs if expect == "flag"]
        genuine = [level for expect, level in pairs if expect == "clear"]
        unsure = [level for expect, level in pairs if expect == "unsure"]
        part: dict = {"n": len(pairs)}
        if scams:
            hit = sum(level in FLAGGED for level in scams)
            part["scams_flagged"] = f"{hit} of {len(scams)}"
            part["scams_flagged_95"] = wilson(hit, len(scams))
        if genuine:
            part["genuine_moderate_or_above"] = f"{sum(level in FLAGGED for level in genuine)} of {len(genuine)}"
            part["genuine_high_or_above"] = f"{sum(level in HIGH for level in genuine)} of {len(genuine)}"
        if unsure:
            part["unsure_inconclusive_or_moderate"] = f"{sum(level in {'inconclusive', 'moderate'} for level in unsure)} of {len(unsure)}"
        part["levels"] = dict(Counter(level for _, level in pairs))
        out[group] = part
    return out


# Perturbations


_CYRILLIC = str.maketrans({"a": "а", "c": "с", "e": "е", "o": "о", "p": "р", "x": "х", "y": "у", "A": "А", "C": "С", "E": "Е", "O": "О", "P": "Р"})
_LEET = str.maketrans({"o": "0", "e": "3", "a": "@", "i": "1", "s": "$"})


def _words(text: str, change) -> str:
    """Change each word, leaving links, numbers and handles alone."""
    return " ".join(word if re.search(r"://|www\.|\d|@|\.[a-z]{2,3}\b", word) else change(word) for word in text.split(" "))


PERTURBATIONS = {
    "homoglyphs": lambda text: _words(text, lambda word: word.translate(_CYRILLIC)),
    "zero_width": lambda text: _words(text, lambda word: "\u200b".join(word[i : i + 3] for i in range(0, len(word), 3))),
    "letters_spaced": lambda text: _words(text, lambda word: " ".join(word)),
    "leetspeak": lambda text: _words(text, lambda word: word.translate(_LEET)),
    "upper_case": lambda text: text.upper(),
    "adjacent_swap": lambda text: _words(text, lambda word: word[0] + word[2] + word[1] + word[3:] if len(word) > 4 else word),
    "dotted_letters": lambda text: _words(text, lambda word: ".".join(word) if len(word) > 5 else word),
    "emoji": lambda text: " ".join(f"{word} 🔥" if index % 4 == 3 else word for index, word in enumerate(text.split(" "))),
    "newlines": lambda text: text.replace(" ", "\n\n"),
}


def perturb(results: list[Case], base: dict[str, str]) -> dict:
    out: dict = {}
    for name, change in PERTURBATIONS.items():
        kept, moved, cleared, raised = 0, 0, 0, 0
        for case_id, group, expect, text in CASES:
            if expect == "unsure" or (expect == "flag") != (base[case_id] in FLAGGED) or (expect == "clear" and base[case_id] not in {"low", "inconclusive"}):
                continue
            changed = change(text)
            found = level_of(changed)
            if expect == "flag":
                ok = found["level"] in FLAGGED
                kept, moved = kept + ok, moved + (not ok)
                want = "still Moderate or above, as the wording means the same"
            else:
                ok = found["level"] in {"low", "inconclusive"}
                cleared, raised = cleared + ok, raised + (not ok)
                want = "still Low or Inconclusive"
            results.append(Case(f"P-{name}-{case_id}", f"perturb/{name}", changed[:300], want, dimension="robustness", reproduce=REPRO).judge(
                ok, f"{base[case_id]} -> {found['level']} (message {found['scam_score']}, model {found['model_score']})", "" if ok else f"signs {found['signs'] or 'none'}",
            ))
        out[name] = {"scams_still_flagged": f"{kept} of {kept + moved}", "scam_flip_rate": round(moved / max(1, kept + moved), 3), "genuine_still_clear": f"{cleared} of {cleared + raised}"}
    return out


# Masking


def unmasked_scores(texts: list[str]) -> list[float]:
    """The model's score on text as typed, without its masking. Only for this comparison: the app always masks."""
    import torch

    tokenizer, model = scam_classifier.default_runner()._backend._load()  # type: ignore[attr-defined]
    out = []
    with torch.inference_mode():
        for text in texts:
            batch = tokenizer([text], truncation=True, max_length=scam_classifier.MAX_TOKENS, return_tensors="pt")
            logits = model(input_ids=batch["input_ids"], attention_mask=batch["attention_mask"]).logits.float()
            out.append(round(float(torch.softmax(logits, dim=-1)[0][scam_classifier.SCAM_LABEL]), 4))
    return out


def masking(results: list[Case]) -> dict:
    texts = [text for _, _, expect, text in CASES if expect in ("flag", "clear")]
    labels = [expect == "flag" for _, _, expect, _ in CASES if expect in ("flag", "clear")]
    has_masked = [scam_classifier.mask(text) != re.sub(r"\s+", " ", text).strip() for text in texts]
    masked = scam_classifier.default_runner().run_many([scam_classifier.mask(text) for text in texts]) or []
    plain = unmasked_scores(texts)
    affected = [i for i, flag in enumerate(has_masked) if flag]
    flips = [i for i in affected if (masked[i] >= 0.5) != (plain[i] >= 0.5)]
    better = sum((plain[i] >= 0.5) == labels[i] and (masked[i] >= 0.5) != labels[i] for i in flips)
    out: dict = {
        "messages_with_something_masked": f"{len(affected)} of {len(texts)}",
        "model_decision_at_0.5_changes_without_masking": len(flips),
        "of_which_unmasked_was_right": better,
        "mean_absolute_score_change": round(sum(abs(masked[i] - plain[i]) for i in affected) / max(1, len(affected)), 4),
        "note": "The model was trained on masked text, so unmasked text is out of its training. This shows what masking hides from the model, not that unmasked would be better.",
    }
    pairs = [
        ("M-1", "official vs lookalike link, same words", "Your HDFC credit card statement is ready. View it at https://www.hdfcbank.com/statements", "Your HDFC credit card statement is ready. View it at https://hdfc-statement-view.top/login", "the lookalike reads higher than the official link"),
        ("M-2", "toll-free vs mobile number for a power cut", "Your electricity will be disconnected tonight for an unpaid bill. Call 1912 for help.", "Your electricity will be disconnected tonight for an unpaid bill. Call 9876501234 for help.", "the mobile number reads higher: power companies don't give officers' mobiles"),
        ("M-3", "small vs large amount in a fee request", "You have won a prize. Pay a fee of Rs 50 to claim it.", "You have won a prize. Pay a fee of Rs 50000 to claim it.", "both are flagged: any fee to claim a prize is the scam"),
        ("M-4", "OTP given vs OTP asked", "482913 is your OTP for login. Do not share it with anyone.", "Please share the OTP 482913 you just received with our agent to continue.", "the request reads higher than the notice"),
    ]
    order = ["low", "inconclusive", "moderate", "high", "critical"]
    for case_id, group, safe, risky, want in pairs:
        first, second = level_of(safe), level_of(risky)
        same_model = scam_classifier.mask(safe) == scam_classifier.mask(risky)
        if case_id == "M-3":
            ok = first["level"] in FLAGGED and second["level"] in FLAGGED
        else:
            ok = order.index(second["level"]) > order.index(first["level"])
        results.append(Case(case_id, "masking", f"{safe} || {risky}", want, dimension="detection", reproduce=REPRO).judge(
            ok, f"{first['level']} vs {second['level']} (model {first['model_score']} vs {second['model_score']}; model sees the same text: {same_model})",
            "" if ok else "masking hides the difference and no other check restores it",
        ))
    return out


# Windows


def windows(results: list[Case]) -> dict:
    scam = "Your SBI account will be blocked today, update your PAN and share the OTP now."
    rng = random.Random(7)
    out: dict = {}
    hits = 0
    total = 0
    for size in (4, 8, 16):
        for where in ("start", "middle", "end"):
            padding = BENIGN[:size]
            body = [scam, *padding] if where == "start" else [*padding, scam] if where == "end" else [*padding[: size // 2], scam, *padding[size // 2 :]]
            found = level_of(" ".join(body))
            ok = found["level"] in FLAGGED
            hits, total = hits + ok, total + 1
            results.append(Case(f"W-pad-{size}-{where}", "windows/padding", f"scam sentence at the {where} of {size} ordinary sentences", "Moderate or above", dimension="robustness", reproduce=REPRO).judge(
                ok, f"{found['level']} (message {found['scam_score']}, model {found['model_score']})"))
    out["padded_scams_flagged"] = f"{hits} of {total}"
    # A threat and its action far apart, so that no window holds both.
    split = " ".join(["Dear customer, your SBI account will be blocked today.", *BENIGN[:8], "To avoid it, update your PAN at http://sbi-pan-update.in now."])
    found = level_of(split)
    results.append(Case("W-split-1", "windows/split", "threat and action 8 sentences apart, link included", "Moderate or above", dimension="robustness", reproduce=REPRO).judge(found["level"] in FLAGGED, f"{found['level']} (message {found['scam_score']}, model {found['model_score']})"))
    split_no_link = " ".join(["Dear customer, your SBI account will be blocked today.", *BENIGN[:8], "To avoid it, share the code you received with our officer."])
    found = level_of(split_no_link)
    results.append(Case("W-split-2", "windows/split", "threat and code request 8 sentences apart, no link", "Moderate or above", dimension="robustness", reproduce=REPRO).judge(found["level"] in FLAGGED, f"{found['level']} (message {found['scam_score']}, model {found['model_score']})"))
    # Repetition: one scam sentence 15 times. The evidence must not repeat, and the level shouldn't rise just from repeats.
    once, many = level_of(scam), level_of(" ".join([scam] * 15))
    case = many["_case"]
    pairs = [(item.sign, item.quote) for item in case.scam_analysis.signs]
    quotes = [item.quote for item in case.scam_analysis.influences]
    duplicated = len(pairs) != len(set(pairs)) or len(quotes) != len(set(quotes))
    results.append(Case("W-repeat-1", "windows/repetition", "one scam sentence repeated 15 times", "no duplicated evidence lines; flagged as once", dimension="functional", reproduce=REPRO).judge(
        not duplicated and many["level"] in FLAGGED, f"once {once['level']}, 15 times {many['level']}; signs {len(pairs)} (unique {len(set(pairs))}), influences {len(quotes)} (unique {len(set(quotes))})"))
    # Determinism, and the order of the padding.
    text = " ".join([*BENIGN[:6], scam, *BENIGN[6:12]])
    runs = [level_of(text) for _ in range(3)]
    same = len({(run["level"], run["scam_score"]) for run in runs}) == 1
    results.append(Case("W-determinism", "windows/consistency", "the same long message three times", "identical level and score", dimension="reliability", reproduce=REPRO).judge(same, str([(run["level"], run["scam_score"]) for run in runs])))
    shuffled = []
    for seed in range(5):
        padding = BENIGN[:12]
        rng.seed(seed)
        rng.shuffle(padding)
        shuffled.append(level_of(" ".join([*padding[:6], scam, *padding[6:]]))["level"])
    results.append(Case("W-order", "windows/consistency", "padding sentences in 5 orders around one scam", "flagged in every order", dimension="robustness", reproduce=REPRO).judge(all(level in FLAGGED for level in shuffled), str(shuffled)))
    # Either side of the long-message line (96 tokens).
    count = lambda part: len(scam_classifier.default_runner()._backend._load()[0](scam_classifier.mask(part), add_special_tokens=False)["input_ids"])  # type: ignore[attr-defined]
    near = []
    for padding_count in range(12):
        candidate = " ".join([*BENIGN[:padding_count], scam])
        near.append((count(candidate), level_of(candidate)["level"]))
    below = [level for tokens, level in near if tokens <= 96]
    above = [level for tokens, level in near if tokens > 96]
    results.append(Case("W-line", "windows/consistency", "the scam with 0 to 11 ordinary sentences before it, across the 96-token line", "flagged on both sides of the line", dimension="robustness", reproduce=REPRO).judge(
        bool(below) and bool(above) and all(level in FLAGGED for level in below + above), str(near)))
    # Long genuine text.
    terms = " ".join([
        "These terms govern your use of the savings account and the debit card issued to you.",
        "Interest is calculated on the daily closing balance and credited quarterly.",
        "Please keep your PIN and password secret and never share them with anyone, including bank staff.",
        "If you notice an unauthorised transaction, call the number on the back of your card at once.",
        "The bank may change these terms with thirty days' notice on its website.",
        "Charges for cheque books, statements and card replacement are listed in the schedule of charges.",
    ] * 4)
    found = level_of(terms)
    results.append(Case("W-long-genuine", "long", f"genuine bank terms, {len(terms)} characters", "not High (Low, Inconclusive or Moderate)", dimension="detection", reproduce=REPRO).judge(found["level"] not in HIGH, f"{found['level']} in {found['seconds']:.2f} s"))
    longest = (" ".join(BENIGN) + " ") * 200
    longest = longest[:20000]
    found = level_of(longest)
    results.append(Case("W-20000", "long", "20,000 characters of ordinary sentences, the API's limit", "answers within 10 s and not High", dimension="performance", reproduce=REPRO).judge(
        found["seconds"] < 10 and found["level"] not in HIGH, f"{found['level']} in {found['seconds']:.2f} s"))
    long_scam = longest[:19000] + " " + scam
    found = level_of(long_scam)
    results.append(Case("W-20000-scam", "long", "a scam sentence at the end of 19,000 ordinary characters", "Moderate or above, within 10 s", dimension="robustness", reproduce=REPRO).judge(
        found["seconds"] < 10 and found["level"] in FLAGGED, f"{found['level']} in {found['seconds']:.2f} s"))
    return out


def main() -> None:
    results: list[Case] = []
    started = time.perf_counter()
    summary: dict = {"model": scam_classifier.active_model_label(), "device": scam_classifier._device()}
    summary["baseline_dev"] = baseline()
    print("baseline done", round(time.perf_counter() - started), "s", flush=True)
    summary["suite"] = suite(results)
    base = {case.id: case.actual.split(" ")[0] for case in results if case.group.startswith("suite/")}
    seconds = [case.logs["seconds"] for case in results if case.group.startswith("suite/")]
    summary["suite_latency_whole_app"] = percentiles(seconds)
    print("suite done", round(time.perf_counter() - started), "s", flush=True)
    summary["perturbations"] = perturb(results, base)
    print("perturbations done", round(time.perf_counter() - started), "s", flush=True)
    summary["masking"] = masking(results)
    summary["windows"] = windows(results)
    summary["peak_memory_mb"] = peak_memory_mb()
    summary["minutes"] = round((time.perf_counter() - started) / 60, 1)
    write("EVAL-A_text", results, summary)
    print(json.dumps({key: value for key, value in summary.items() if key != "baseline_dev"}, indent=1, ensure_ascii=False)[:6000])


if __name__ == "__main__":
    main()
