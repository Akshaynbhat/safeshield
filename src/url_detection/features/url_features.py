"""Engineered URL features. Pure Python, no network, never raises on bad input.

Keywords such as "login" or "verify" are one feature among many: they appear in genuine URLs too, so nothing here
decides anything on its own. Scheme features are computed for evidence, but the training pipeline leaves them out of
the model when they turn out to record how a source wrote URLs rather than anything about the URL (see
reports/url_pipeline/data_quality_report.md).
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlsplit

MAX_CHARS = 4096
_KEYWORDS = ("login", "logon", "signin", "verify", "secure", "account", "update", "confirm", "banking", "password", "wallet",
             "webscr", "billing", "suspend", "unlock", "recover", "support", "invoice", "payment", "auth")
_REDIRECT_KEYS = {"url", "redirect", "redirect_uri", "redirect_url", "next", "return", "returnurl", "return_to", "goto", "dest", "destination", "target", "continue", "u", "r"}
_RISKY_EXTENSIONS = {"exe", "apk", "scr", "bat", "cmd", "msi", "jar", "vbs", "ps1", "dll", "bin", "sh", "elf", "arm", "arm7", "mips", "x86", "i686", "dmg", "iso", "img"}
_ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "gz", "tar", "tgz"}
_PAGE_EXTENSIONS = {"php", "asp", "aspx", "jsp", "cgi", "pl"}
_HEX = re.compile(r"[0-9a-f]{16,}")
_DIGIT_RUN = re.compile(r"\d+")
_CONSONANTS = re.compile(r"[bcdfghjklmnpqrstvwxz]{5,}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length", "fragment_length",
    "subdomain_count", "host_dot_count", "host_hyphen_count", "host_digit_count", "host_digit_ratio",
    "url_dot_count", "url_hyphen_count", "url_digit_count", "url_digit_ratio", "url_letter_ratio",
    "special_char_count", "special_char_ratio", "path_depth", "query_param_count", "percent_encoded_count",
    "host_entropy", "url_entropy", "longest_token_length", "longest_digit_run", "consonant_run_count", "hex_run_count",
    "host_is_ip", "host_is_numeric_form", "punycode", "non_ascii_host", "has_at_sign", "double_slash_in_path", "has_port",
    "redirect_parameter", "embedded_url", "risky_extension", "archive_extension", "page_extension",
    "keyword_count", "keyword_in_host", "tld_length", "registered_domain_length", "host_label_max_length",
    "is_shortener", "is_shared_platform", "truncated",
    # Recorded for evidence. Excluded from training when found to be a source artifact.
    "scheme_https", "scheme_http", "scheme_missing", "scheme_other",
]
SCHEME_FEATURES = ("scheme_https", "scheme_http", "scheme_missing", "scheme_other")


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum(count / total * math.log2(count / total) for count in counts.values())


def _numeric_host(host: str) -> tuple[bool, bool]:
    """(is an IP address, is a disguised numeric form such as 0x7f000001 or 2130706433)."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True, False
    except ValueError:
        pass
    parts = host.split(".")
    if parts and all(re.fullmatch(r"(0x[0-9a-f]+|\d+)", part) for part in parts) and len(parts) <= 4:
        return False, True
    return False, False


def split_url(url: object) -> tuple[str, str, str, str, str, str, bool]:
    """(scheme, host, port, path, query, fragment, truncated). Empty strings when the input can't be read."""
    text = str(url or "")
    truncated = len(text) > MAX_CHARS
    text = _CONTROL.sub("", text[:MAX_CHARS]).strip()
    scheme = ""
    match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]{1,15}):", text)
    if match and text[match.end():match.end() + 2] == "//":
        scheme = match.group(1).casefold()
    elif match and match.group(1).casefold() in ("javascript", "data", "mailto", "file", "vbscript"):
        return match.group(1).casefold(), "", "", text[match.end():], "", "", truncated
    work = text if scheme else f"http://{text}"
    try:
        parts = urlsplit(work)
        host = (parts.hostname or "").rstrip(".")
        try:
            port = str(parts.port or "")
        except ValueError:
            port = "invalid"
        return scheme, host.casefold(), port, parts.path or "", parts.query or "", parts.fragment or "", truncated
    except ValueError:
        return scheme, "", "", "", "", "", truncated


def extract(url: object) -> dict[str, float]:
    """Every feature in FEATURE_NAMES, as floats."""
    from backend.text.domains import registered_domain
    from backend.text.host_kind import SHORTENER, USER_CONTENT, host_kind

    scheme, host, port, path, query, fragment, truncated = split_url(url)
    text = str(url or "")[:MAX_CHARS]
    body = f"{host}{path}{'?' + query if query else ''}"
    is_ip, numeric_form = _numeric_host(host) if host else (False, False)
    domain = registered_domain(host, private=True) if host and not is_ip and not numeric_form else host
    labels = host.split(".") if host else []
    sub = max(0, len(labels) - len(domain.split("."))) if domain else 0
    lowered = unquote(body).casefold()
    params = parse_qsl(query, keep_blank_values=True)
    extension = path.rsplit("/", 1)[-1].rsplit(".", 1)[-1].casefold() if "." in path.rsplit("/", 1)[-1] else ""
    try:
        kind = host_kind(f"http://{host}{path}") if host else None
    except Exception:  # noqa: BLE001 - A feature must never fail on odd input.
        kind = None
    letters = sum(ch.isalpha() for ch in body)
    digits = sum(ch.isdigit() for ch in body)
    special = sum(not ch.isalnum() for ch in body)
    tokens = re.split(r"[^a-z0-9]+", lowered)
    values = {
        "url_length": len(text), "host_length": len(host), "path_length": len(path), "query_length": len(query), "fragment_length": len(fragment),
        "subdomain_count": sub, "host_dot_count": host.count("."), "host_hyphen_count": host.count("-"),
        "host_digit_count": sum(ch.isdigit() for ch in host), "host_digit_ratio": sum(ch.isdigit() for ch in host) / max(1, len(host)),
        "url_dot_count": body.count("."), "url_hyphen_count": body.count("-"), "url_digit_count": digits,
        "url_digit_ratio": digits / max(1, len(body)), "url_letter_ratio": letters / max(1, len(body)),
        "special_char_count": special, "special_char_ratio": special / max(1, len(body)),
        "path_depth": len([part for part in path.split("/") if part]), "query_param_count": len(params), "percent_encoded_count": body.count("%"),
        "host_entropy": _entropy(host), "url_entropy": _entropy(body), "longest_token_length": max((len(token) for token in tokens), default=0),
        "longest_digit_run": max((len(run) for run in _DIGIT_RUN.findall(body)), default=0),
        "consonant_run_count": len(_CONSONANTS.findall(lowered)), "hex_run_count": len(_HEX.findall(lowered)),
        "host_is_ip": float(is_ip), "host_is_numeric_form": float(numeric_form), "punycode": float("xn--" in host),
        "non_ascii_host": float(any(ord(ch) > 127 for ch in host)), "has_at_sign": float("@" in text.split("?", 1)[0]),
        "double_slash_in_path": float("//" in path), "has_port": float(bool(port) and port not in ("80", "443")),
        "redirect_parameter": float(any(key.casefold() in _REDIRECT_KEYS and ("http" in value.casefold() or value.startswith("/")) for key, value in params)),
        "embedded_url": float("http" in unquote(path + "?" + query).casefold() or "www." in unquote(path + "?" + query).casefold()),
        "risky_extension": float(extension in _RISKY_EXTENSIONS), "archive_extension": float(extension in _ARCHIVE_EXTENSIONS),
        "page_extension": float(extension in _PAGE_EXTENSIONS),
        "keyword_count": sum(word in lowered for word in _KEYWORDS), "keyword_in_host": float(any(word in host for word in _KEYWORDS)),
        "tld_length": len(labels[-1]) if labels else 0, "registered_domain_length": len(domain or ""),
        "host_label_max_length": max((len(label) for label in labels), default=0),
        "is_shortener": float(bool(kind) and kind.kind == SHORTENER), "is_shared_platform": float(bool(kind) and kind.kind == USER_CONTENT),
        "truncated": float(truncated),
        "scheme_https": float(scheme == "https"), "scheme_http": float(scheme == "http"), "scheme_missing": float(scheme == ""),
        "scheme_other": float(scheme not in ("", "http", "https")),
    }
    return {name: float(values[name]) for name in FEATURE_NAMES}


def vector(url: object, names: list[str] | None = None) -> list[float]:
    values = extract(url)
    return [values[name] for name in (names or FEATURE_NAMES)]
