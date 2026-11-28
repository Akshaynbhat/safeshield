"""Links to notes, clipboard and paste sites (29 November 2026): the address is only an ID, so the note decides.
No real link is opened: the page is supplied by the test."""

import pytest
from fastapi.testclient import TestClient

from backend.api.app import main
from backend.api.app.main import CASE_STORE, CASES, app
from backend.api.app.models import LinkPage, ModuleStatus
from backend.text.host_kind import SHORTENER, USER_CONTENT, host_kind, is_notes_host
from backend.text.links import _page_record, _read_page, investigate_link
from backend.text.safe_http import HttpResponse

client = TestClient(app)
NOTE_URL = "https://klipit.in/Xq7kP2"
SCAM_NOTE = ("Dear customer, your SBI account is blocked today. Share the OTP sent to your mobile to unblock it now, "
             "or pay Rs 10 to the UPI ID kyc-update@ybl within 1 hour to avoid permanent closure.")
PLAIN_NOTE = ("Shopping list for Sunday lunch at home: two kilos of tomatoes, onions, rice, curd, coriander and a dozen eggs. "
              "Also remember to pick up the dry cleaning on the way back and call the plumber about the kitchen tap.")


def test_notes_sites_are_their_own_kind_and_short_links_are_unchanged():
    kind = host_kind(NOTE_URL)
    assert kind.kind == USER_CONTENT and kind.opaque and kind.name == "klipit.in" and is_notes_host(NOTE_URL)
    assert host_kind("https://smsd.in/bc0H1TrpB").kind == SHORTENER and not is_notes_host("https://smsd.in/bc0H1TrpB")
    assert host_kind("https://pastebin.com/abc123").kind == USER_CONTENT and is_notes_host("pastebin.com")


def _page(html: str, url: str = NOTE_URL) -> LinkPage:
    response = HttpResponse(url, 200, {"content-type": "text/html; charset=utf-8"}, html.encode())
    from backend.api.app.models import LinkRedirects

    return _page_record(response, _read_page(response), LinkRedirects(status=ModuleStatus.COMPLETE), url)


def test_the_note_is_read_from_its_box_not_the_site_text():
    html = ("<html><body><h1>Klipit</h1><p>What is Klipit? An online clipboard to copy data between devices.</p>"
            f"<textarea id='data'>{SCAM_NOTE}</textarea><script>var x = 1;</script></body></html>")
    page = _page(html)
    assert page.text == SCAM_NOTE
    assert "online clipboard" not in (page.text or "")
    assert "text" not in page.model_dump()  # never stored with the case


def test_without_a_box_the_visible_text_is_used():
    page = _page(f"<html><body><article><p>{PLAIN_NOTE}</p></article></body></html>")
    assert PLAIN_NOTE.split()[0] in (page.text or "") and "kitchen tap" in (page.text or "")


@pytest.fixture
def fresh_store():
    CASES.clear()
    CASE_STORE.clear()


def _serve(monkeypatch, page: LinkPage | None):
    def check(url, search_web):
        report = investigate_link(url, offline_reason="supplied by the test")
        if page is not None:
            report.page = page
        return report

    monkeypatch.setattr(main, "_check_link", check)


def _analyse(url=NOTE_URL):
    response = client.post("/api/cases/analyze", json={"url": url, "search_web": True})
    assert response.status_code == 200, response.text
    return response.json()


def test_a_scam_note_reads_high_and_quotes_the_note(monkeypatch, fresh_store):
    _serve(monkeypatch, LinkPage(status=ModuleStatus.COMPLETE, http_status=200, text=SCAM_NOTE))
    body = _analyse()
    link = body["link_analysis"]
    assert link["notes_site"] and link["note_read"] and "text" not in link["page"]
    assert body["overall_risk"] in ("high", "critical")
    signs = body["scam_analysis"]["signs"]
    assert signs and all(sign["source"] == "linked_note" for sign in signs)


def test_a_harmless_note_reads_low(monkeypatch, fresh_store):
    _serve(monkeypatch, LinkPage(status=ModuleStatus.COMPLETE, http_status=200, text=PLAIN_NOTE))
    body = _analyse()
    assert body["link_analysis"]["note_read"]
    assert body["overall_risk"] in ("low", "inconclusive") and body["classification"] != "potentially_fraudulent"
    # The notes link is never what holds a result above Low once its note was read. (Without the message model, which
    # isn't in the repository, a message can't read Low by its own rule; with it, this note reads Low, 8 out of 100.)
    link = next(item for item in body["unified_risk"]["components"] if item["name"] == "link")
    assert not link["blocks_low"] and "was read and checked" in link["note"]


def test_an_unread_note_cant_be_told_and_says_what_to_do(monkeypatch, fresh_store):
    _serve(monkeypatch, LinkPage(status=ModuleStatus.UNAVAILABLE, reason="The page could not be read."))
    body = _analyse()
    link = body["link_analysis"]
    assert link["notes_site"] and not link["note_read"]
    assert body["overall_risk"] == "inconclusive"
    assert any("opens a note on klipit.in" in line and "Paste the note's text" in line for line in link["limitations"])


def test_an_ordinary_link_is_not_read_as_a_note(monkeypatch, fresh_store):
    _serve(monkeypatch, LinkPage(status=ModuleStatus.COMPLETE, http_status=200, text=SCAM_NOTE))
    body = _analyse("https://town-library.example/hours")
    assert not body["link_analysis"]["notes_site"] and body["scam_analysis"] is None
