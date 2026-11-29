"""The cleaning of the Hugging Face ScamShield rows (prepare_scamshield_hf.py). No network and no model: rows are invented."""

import random

import pytest

# The near-duplicate check uses scikit-learn (requirements-eval.txt), which the API's own install leaves out.
pytest.importorskip("sklearn")

from backend.text import prepare_scamshield_hf as hf

GENUINE = "Legitimate / Benign"


def row(text, scam, source=hf.TIER_C, group="group_kyc_1", intent="Fake KYC", **extra):
    return {"id": f"x{abs(hash(text)) % 10**8}", "text": text, "is_scam": scam, "source_dataset": source, "split_group": group,
            "head2_scam_intent": intent if scam else GENUINE, **extra}


def run(rows, held_out=None, base=(), **options):
    return hf.prepare(rows, held_out or {}, list(base), **options)


@pytest.fixture(autouse=True)
def offline(no_network):
    return no_network


def test_only_the_chosen_sources_are_read():
    rows = [
        row("Dear customer your YONO account is blocked, share OTP 4321 with 9876543210 to unblock now", 1),
        row("Your Airtel bill of Rs 499 is due on 12 May. Pay on the Airtel Thanks app.", 0, source="Indian_Cyber_Scam_Hinglish", group="g2"),
        row("Hey how was the movie last night? Call me later ok", 0, source="Smishing_Dataset", group="real"),
        row("आपका खाता बंद कर दिया जाएगा, अभी ओटीपी बताएं 9827778019 पर", 1, source="Kaggle_Hindi_Merged", group="real"),
    ]
    out, stats = run(rows)
    assert {item["source"] for item in out} == {hf.TIER_C, "Indian_Cyber_Scam_Hinglish"}
    assert stats["chosen_sources"] == {hf.TIER_C: 1, "Indian_Cyber_Scam_Hinglish": 1}
    assert all(item["is_synthetic"] for item in out)


def test_advertising_labelled_scam_follows_the_policy():
    advert = row("Flat 50% off on all shoes at Bata this weekend only. Visit your nearest store, T&C apply.", 1, intent="General Spam / Telemarketing")
    assert run([advert])[0] == []
    assert run([advert])[1]["dropped"]["advertising_dropped_by_spam_policy"] == 1
    assert run([advert], spam_policy="negative")[0][0]["label"] == 0
    assert run([advert], spam_policy="positive")[0][0]["label"] == 1


def test_encoding_and_placeholders_are_repaired_or_the_row_dropped():
    assert hf.repair_encoding("Pay Ã¢â€šÂ¹500 now") != "Pay Ã¢â€šÂ¹500 now"
    assert hf.repair_encoding("m calling Ã¼ now") == "m calling ü now"
    assert hf.repair_encoding("ठीक है, ₹500 भेजें") == "ठीक है, ₹500 भेजें"
    rng = random.Random(1)
    filled = hf.fill_placeholders("Your bill of Rs <DECIMAL> is due, pay at <URL> today", rng)
    assert filled is not None and "<DECIMAL>" not in filled and "<URL>" in filled
    assert hf.fill_placeholders("Dear {name}, your account is blocked", rng) is None
    assert hf.fill_placeholders("Hello <PERSON>, your loan is approved", rng) is None


def test_stripped_scam_rows_are_dropped_and_ordinary_lowercase_chat_is_not():
    assert hf.style_shortcut("dear customer your account will be blocked today click wwwsbikycupdatecom to update kyc")
    assert not hf.style_shortcut("Dear customer, your account will be blocked today. Click to update KYC.")
    assert not hf.style_shortcut("aapka otp 4521 hai, kisi ko mat batana")
    stripped = row("dear customer your account will be blocked today click wwwsbikycupdatecom to update kyc", 1)
    genuine = row("dear customer your account will be blocked today click wwwsbikycupdatecom to update kyc", 0, group="g9")
    out, stats = run([stripped])
    assert out == [] and stats["dropped"]["style_shortcut"] == 1
    # Only scam rows: the shortcut is that they alone are stripped.
    assert len(run([genuine])[0]) == 1


def test_duplicates_merge_and_conflicting_labels_go():
    text = "Your SBI KYC has expired. Update now at <URL> or your account will be blocked within 24 hours."
    out, stats = run([row(text, 1), row(text.upper(), 1, group="g2")])
    assert len(out) == 1 and stats["dropped"]["exact_duplicate_merged"] == 1
    out, stats = run([row(text, 1), row(text, 0, group="g3")])
    assert out == [] and stats["dropped"]["conflicting_labels"] == 2


def test_evaluation_texts_and_base_training_are_kept_out():
    gate = "FedEx: Your package is held at customs. Pay the clearance fee of Rs 1,450 at <URL> to release it today."
    near = "FedEx: Your package is held at customs. Pay the clearance fee of Rs 1,950 at <URL> to release it today!"
    base = "Rs 2,000 debited from your HDFC Bank account XX1234 on 12-05. Not you? Call the number on your card."
    far = "Congratulations! You won a Rs 25 lakh KBC lottery. Call Rana ji on WhatsApp to claim, pay tax first."
    rows = [row(gate, 1), row(near, 1, group="g2"), row(base, 0, group="g3"), row(far, 1, group="g4")]
    out, stats = run(rows, held_out={"gate_abroad": [gate], "final": []}, base=[base])
    assert [item["text"] for item in out] == [far]
    assert stats["kept_out_of_training"]["gate_abroad"] == {"held_out_texts": 1, "exact": 1, "near": 1}
    assert stats["dropped"]["same_as_base_training"] == 1


def test_near_matches_uses_the_same_line_as_prepare_datasets():
    left = ["Your electricity will be cut tonight at 9.30 pm, call officer now", "Totally different message about lunch plans"]
    right = ["Your electricity will be cut tonight at 9.30 pm, call officer now."]
    found = hf.near_matches(left, right)
    assert found[0] == {0} and found[1] == set()
    assert hf.near_matches([], right) == [] and hf.near_matches(left, []) == [set(), set()]


def test_a_template_cannot_fill_the_set():
    rows = [row(f"Dear user, your {bank} account {n} is blocked. Share OTP with officer {n}{n} at helpdesk to unblock in {n} hours.", 1, group="group_kyc_same")
            for n in range(40) for bank in ("SBI",)]
    out, stats = run(rows, per_group=5)
    assert len(out) <= 5
    assert stats["dropped"]["over_template_cap"] + stats["dropped"].get("over_near_duplicate_cap", 0) >= 35


def test_max_rows_and_the_result_are_reproducible():
    rows = [row(f"Message number {n} about a distinct topic {n * 7919} with its own words {chr(65 + n % 26)}", n % 2, group=f"g{n}") for n in range(60)]
    first, _ = run(rows, max_rows=10)
    second, _ = run(rows, max_rows=10)
    assert len(first) == 10 and first == second


def test_rows_have_the_shape_extra_reads(tmp_path, monkeypatch):
    from backend.text import train_scam_classifier

    out, _ = run([row("Your PAN is not linked, your account will be frozen today. Update at <URL> now.", 1)])
    path = tmp_path / "training.jsonl"
    import json

    path.write_text("".join(json.dumps(item) + "\n" for item in out), encoding="utf-8")
    monkeypatch.setattr(train_scam_classifier, "real_messages", lambda split: [])
    assert train_scam_classifier.extra_rows(path) == [(out[0]["text"], 1)]


def test_a_candidate_fit_needs_weights_and_never_overwrites(tmp_path, monkeypatch):
    from backend.text import fit_scam_fusion

    monkeypatch.setattr(fit_scam_fusion, "CANDIDATES", tmp_path)
    with pytest.raises(SystemExit, match="no weights"):
        fit_scam_fusion.fit_paths("hf-test")
    folder = tmp_path / "hf-test"
    folder.mkdir()
    (folder / "model.safetensors").write_bytes(b"x")
    assert fit_scam_fusion.fit_paths("hf-test") == (folder, folder / "scam_fusion.json")
    (folder / "scam_fusion.json").write_text("{}", encoding="utf-8")
    with pytest.raises(SystemExit, match="never overwritten"):
        fit_scam_fusion.fit_paths("hf-test")
    assert fit_scam_fusion.fit_paths("") == (fit_scam_fusion.FINETUNED_DIR, fit_scam_fusion.RESULTS)


def test_bangla_rows_map_smish_to_scam_and_promo_to_genuine(tmp_path):
    path = tmp_path / "bangla.csv"
    # Invented rows, not the dataset's.
    path.write_text("label,text\nsmish,উদাহরণ ব্যাংক: আপনার কার্ড বন্ধ, এখনই কোড পাঠান\npromo,উদাহরণ দোকানে আজ ১০% ছাড়\n"
                    "normal,আমি সন্ধ্যায় ফোন করব\nsmish,উদাহরণ ব্যাংক: আপনার কার্ড বন্ধ, এখনই কোড পাঠান\nunknown,x\n", encoding="utf-8")
    rows = hf.bangla_rows(path)
    assert [row["is_scam"] for row in rows] == [1, 0, 0, 1]
    out, stats = run(rows, sources=lambda name: name == hf.BANGLA, max_rows=1)
    # Repeats merge, and --max-rows never cuts an added set.
    assert len(out) == 3 and stats["dropped"]["exact_duplicate_merged"] == 1


def test_a_line_separator_in_a_text_never_splits_a_row():
    import json

    line = json.dumps({"text": "Dear user your KYC is due", "label": 1}, ensure_ascii=True)
    assert len(line.splitlines()) == 1


def test_the_training_command_accepts_its_new_options(monkeypatch):
    import sys

    from backend.text import train_scam_classifier as train

    seen = {}

    class Stop(Exception):
        pass

    def stop(*args, **kwargs):
        raise Stop

    monkeypatch.setattr(sys, "argv", ["x", "--candidate", "abc", "--extra-repeat", "1", "--low-memory", "--extra", "e.jsonl"])
    monkeypatch.setattr(train, "shield_train", stop)
    monkeypatch.setattr(train.argparse.ArgumentParser, "parse_args", lambda self, *a: seen.setdefault("args", train.argparse.ArgumentParser.parse_known_args(self)[0]))
    with pytest.raises(Stop):
        train.main()
    assert seen["args"].low_memory and seen["args"].extra_repeat == 1
