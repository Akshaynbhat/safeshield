"""My Results as a CSV file (1 December 2026): the same rows and filters as the table, only the user's own, masked previews,
and no cell that a spreadsheet would run as a formula."""

import csv
import io
import sqlite3
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.api.app import results
from backend.api.app.auth import THROTTLE
from backend.api.app.main import CASE_STORE, CASES, app

# Test values only, for the throwaway test database.
PASSWORD = "correct horse battery"
SCAM = "Dear customer your SBI account will be blocked today. Update your KYC now and share the OTP sent to your phone."
GENUINE = "Rs 1,250.00 debited from A/c XX1234 on 28-11-26 to Swiggy. Ref no 4431. Never share your OTP with anyone."


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.delenv("AUTH_REQUIRED", raising=False)
    CASES.clear()
    CASE_STORE.clear()
    THROTTLE.clear()
    with sqlite3.connect(CASE_STORE.path) as connection:
        for table in ("case_index", "user_feedback", "feedback"):
            connection.execute(f"DELETE FROM {table}")


def account():
    client = TestClient(app)
    assert client.post("/api/auth/signup", json={"email": f"{uuid4().hex}@example.test", "password": PASSWORD}).status_code == 201
    return client


def rows(response):
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/csv")
    assert "attachment" in response.headers["content-disposition"]
    body = response.content.decode("utf-8-sig")  # Excel's byte-order mark is there, and removed here.
    return list(csv.DictReader(io.StringIO(body)))


def test_export_needs_an_account():
    assert TestClient(app).get("/api/me/results.csv").status_code == 401


def test_export_holds_only_the_users_own_results_with_the_tables_filters():
    me, other = account(), account()
    for text in (SCAM, GENUINE):
        assert me.post("/api/cases/analyze", json={"text": text}).status_code == 200
    assert other.post("/api/cases/analyze", json={"text": SCAM}).status_code == 200

    every = rows(me.get("/api/me/results.csv"))
    table = me.get("/api/me/results").json()
    assert len(every) == table["total"] == 2
    assert {row["case_id"] for row in every} == {item["case_id"] for item in table["items"]}
    assert list(every[0]) == list(results.EXPORT_COLUMNS)
    assert all(row["risk_score_0_100"].isdigit() for row in every)

    scams = rows(me.get("/api/me/results.csv", params={"classification": "potentially_fraudulent"}))
    filtered = me.get("/api/me/results", params={"classification": "potentially_fraudulent"}).json()
    assert len(scams) == filtered["total"]


def test_cells_a_spreadsheet_would_run_are_written_as_text():
    assert results._cell("preview_masked", "=HYPERLINK(\"http://x.example\")").startswith("'=")
    assert results._cell("preview_masked", "+91 98xxxxxx") == "'+91 98xxxxxx"
    assert results._cell("preview_masked", "Your account") == "Your account"
    assert results._cell("risk_score_0_100", 0.874) == "87"
    assert results._cell("demo_replay", True) == "yes"
    assert results._cell("category", None) == ""
