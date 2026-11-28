"""The Evaluation page's numbers (evaluation.py) and its admin-only, save-nothing run. Rows are invented."""

import sqlite3

from fastapi.testclient import TestClient

from backend.api.app import evaluation
from backend.api.app.main import CASE_STORE, app
from backend.api.tests.test_review import account, decide, fresh, give, submit  # noqa: F401 - fresh is a fixture


def rows(*pairs):
    return [{"expected": expected, "predicted": predicted, "id": str(index), "channel": "sms", "language": "en", "risk_level": "x",
             "score": None, "why": "", "explanation": "", "steps": []} for index, (expected, predicted) in enumerate(pairs)]


def test_binary_counts_and_rates():
    found = evaluation.binary(rows(
        ("potentially_fraudulent", "potentially_fraudulent"), ("potentially_fraudulent", "likely_safe"),
        ("suspicious", "inconclusive"), ("likely_safe", "likely_safe"), ("likely_safe", "suspicious"),
    ))
    assert found["matrix"] == {"tp": 2, "fn": 1, "fp": 1, "tn": 1}
    assert found["precision"] == 0.6667 and found["recall"] == 0.6667 and found["f1"] == 0.6667
    assert found["accuracy"] == 0.6 and found["false_positive_rate"] == 0.5 and found["false_negative_rate"] == 0.3333
    assert found["inconclusive_rate"] == 0.2


def test_three_way_matrix_and_per_class_scores():
    found = evaluation.three_way(rows(
        ("potentially_fraudulent", "potentially_fraudulent"), ("potentially_fraudulent", "suspicious"),
        ("likely_safe", "likely_safe"), ("likely_safe", "inconclusive"),
    ))
    assert found["matrix"]["potentially_fraudulent"]["suspicious"] == 1 and found["matrix"]["likely_safe"]["inconclusive"] == 1
    assert found["per_class"]["potentially_fraudulent"] == {"support": 2, "precision": 1.0, "recall": 0.5, "f1": 0.6667}
    assert found["per_class"]["suspicious"]["support"] == 0 and found["accuracy"] == 0.5


def test_empty_and_perfect_sets_dont_divide_by_zero():
    assert evaluation.binary([])["precision"] is None
    perfect = evaluation.binary(rows(("potentially_fraudulent", "potentially_fraudulent"), ("likely_safe", "likely_safe")))
    assert perfect["f1"] == 1.0 and perfect["false_positive_rate"] == 0.0


def test_the_case_file_is_labelled_and_invented():
    cases = evaluation.load_cases()
    assert len(cases) >= 50
    assert {case["channel"] for case in cases} == {"sms", "email", "url"}
    assert all(case["expected"] in evaluation.CLASSES and (case.get("text") or case.get("url")) for case in cases)
    for case in cases:
        if "http" in (case.get("url") or "") and case["expected"] != "likely_safe":
            assert ".example" in case["url"] or case["url"].startswith("http://192.0.2."), case["id"]


def test_only_administrators_run_it_and_nothing_is_saved(tmp_path, monkeypatch):
    from backend.api.app import main

    monkeypatch.setattr(main, "evaluation_dir", lambda: tmp_path)
    monkeypatch.setattr(evaluation, "load_cases", lambda path=None: [
        {"id": "a", "channel": "sms", "language": "en", "expected": "potentially_fraudulent", "text": "Share your OTP now or your SBI account is blocked today."},
        {"id": "b", "channel": "url", "language": "en", "expected": "potentially_fraudulent", "url": "http://sbi-kyc-update-login.example/verify"},
    ])
    assert TestClient(app).post("/api/admin/evaluation/run").status_code in (401, 403)
    assert account().post("/api/admin/evaluation/run").status_code == 403
    with sqlite3.connect(CASE_STORE.path) as connection:
        before = connection.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
    admin = account(admin=True)
    ran = admin.post("/api/admin/evaluation/run")
    assert ran.status_code == 200, ran.text
    body = ran.json()
    assert body["n"] == 2 and body["contextual_ai"] == "off" and "matrix" in body["binary"]
    with sqlite3.connect(CASE_STORE.path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == before
    shown = admin.get("/api/admin/evaluation").json()
    assert shown["latest"]["run_at"] == body["run_at"] and len(shown["history"]) == 1 and shown["verified"]["n"] == 0


def test_verified_matrix_compares_the_ai_with_administrators():
    user, admin = account(), account(admin=True)
    case = submit(user)
    feedback_id = give(user, case["case_id"], verdict="incorrect", suggested_classification="likely_safe", explanation="Mine.").json()["feedback"]["id"]
    assert decide(admin, feedback_id, action="approve", explanation="Checked.").status_code == 200
    with sqlite3.connect(CASE_STORE.path) as connection:
        found = evaluation.verified_matrix(connection)
    assert found["n"] == 1 and found["binary"]["matrix"]["tn"] + found["binary"]["matrix"]["fp"] == 1
