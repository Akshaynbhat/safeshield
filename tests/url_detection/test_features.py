"""URL feature extraction: correct counts, safe on hostile input, no network."""

import socket

import pytest

from src.url_detection.features.url_features import (
    FEATURE_NAMES,
    extract,
    split_url,
    vector,
)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("feature extraction tried to use the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def test_structure_is_counted():
    values = extract("https://login.secure.example-bank.co.uk/path/to/page.php?a=1&b=2#top")
    assert values["host_length"] == len("login.secure.example-bank.co.uk")
    assert values["subdomain_count"] == 2 and values["path_depth"] == 3 and values["query_param_count"] == 2
    assert values["host_hyphen_count"] == 1 and values["page_extension"] == 1 and values["scheme_https"] == 1
    assert values["fragment_length"] == 3 and values["keyword_count"] >= 2


def test_ip_numeric_and_punycode_hosts():
    assert extract("http://192.168.10.5/admin")["host_is_ip"] == 1
    assert extract("http://[2001:db8::1]/x")["host_is_ip"] == 1
    assert extract("http://0x7f000001/x")["host_is_numeric_form"] == 1
    assert extract("http://xn--pypal-4ve.com/")["punycode"] == 1
    assert extract("http://раypal.com/")["non_ascii_host"] == 1


def test_redirects_embedded_urls_and_extensions():
    values = extract("https://example.com/out?url=https%3A%2F%2Fevil.example%2Flogin")
    assert values["redirect_parameter"] == 1 and values["embedded_url"] == 1
    assert extract("http://203.0.113.9:8080/bins/mozi.arm7")["risky_extension"] == 1
    assert extract("http://203.0.113.9:8080/bins/mozi.arm7")["has_port"] == 1
    assert extract("https://files.example.com/report.zip")["archive_extension"] == 1
    assert extract("https://user@evil.example/")["has_at_sign"] == 1


def test_scheme_is_recorded_but_scheme_less_urls_parse_the_same():
    assert extract("example.com/a")["scheme_missing"] == 1
    with_scheme, without = extract("http://example.com/a/b"), extract("example.com/a/b")
    assert with_scheme["host_length"] == without["host_length"] and with_scheme["path_depth"] == without["path_depth"]


@pytest.mark.parametrize("hostile", [
    None, "", "   ", "http://", "http://[::1", "javascript:alert(1)", "data:text/html,<script>", "http://exa mple.com/",
    "http://" + "a" * 100_000 + ".com", "ht!tp://??##", "\x00\x01http://x.example", "http://example.com:99999/", "%%%%",
    "http://例子.测试/路径", "http://ex%00ample.com", 12345,
])
def test_hostile_input_never_raises_and_gives_every_feature(hostile):
    values = extract(hostile)
    assert list(values) == FEATURE_NAMES and all(isinstance(value, float) for value in values.values())


def test_very_long_input_is_capped_and_flagged():
    values = extract("http://example.com/" + "a" * 10_000)
    assert values["truncated"] == 1 and values["url_length"] <= 4096


def test_script_schemes_are_not_treated_as_hosts():
    scheme, host, *_ = split_url("javascript:alert(document.cookie)")
    assert scheme == "javascript" and host == ""


def test_vector_follows_the_named_order():
    assert len(vector("https://example.com/")) == len(FEATURE_NAMES)
    assert vector("https://example.com/", ["host_length", "path_depth"]) == [11.0, 0.0]
