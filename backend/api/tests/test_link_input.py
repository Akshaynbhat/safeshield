"""Links typed without https://, and companies' own short links (29 November 2026)."""

from backend.api.app.models import AnalyzeRequest
from backend.text.host_kind import SHORTENER, host_kind


def test_a_link_without_a_scheme_is_read_as_https() -> None:
    assert str(AnalyzeRequest.model_validate({"url": "www.youtube.example"}).url) == "https://www.youtube.example/"
    assert str(AnalyzeRequest.model_validate({"url": "  portfolio.vercel.example/about  "}).url) == "https://portfolio.vercel.example/about"


def test_a_full_address_is_kept_as_given() -> None:
    assert str(AnalyzeRequest.model_validate({"url": "http://plain.example/x"}).url) == "http://plain.example/x"


def test_an_empty_link_is_no_link() -> None:
    assert AnalyzeRequest.model_validate({"text": "hello there", "url": "   "}).url is None


def test_company_short_links_are_short_links() -> None:
    for address in ("https://canva.link/jazv9x3ch88tcpm", "https://youtu.be/dQw4w9WgXcQ", "https://amzn.to/3abcDEF"):
        assert host_kind(address).kind == SHORTENER, address
