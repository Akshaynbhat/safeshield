"""Registered domains from the Public Suffix List, read offline.

``tldextract`` ships a snapshot of the Public Suffix List, and it is used with no list URLs, so it
never goes online. Without the package, a short hand-written suffix list is used instead, which
is right for common Indian, UK and Australian two-part endings but misses many others.

``private=False`` (the default) uses ICANN suffixes only, which is what domain registries answer
for (RDAP, domain age). ``private=True`` also treats hosting suffixes such as blogspot.com or
github.io as public, so each user's site counts as its own domain.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache

_FALLBACK_TWO_PART = {
    "co.in", "co.uk", "com.au", "gov.in", "org.in", "net.in", "ac.in", "bank.in", "org.uk", "ac.uk", "gov.uk", "nic.in",
    "res.in", "edu.in", "firm.in", "gen.in", "ind.in", "com.br", "co.jp", "co.za", "com.sg", "com.my", "co.nz",
}


# Suffixes newer than the bundled list snapshot: India's 2025 sector domains for banks and
# financial firms. Checked first, so sbi.bank.in reads as sbi.bank.in, not bank.in.
_EXTRA_SUFFIXES = ("bank.in", "fin.in")


@lru_cache(maxsize=2)
def _extractor(private: bool):
    try:
        import tldextract  # pyright: ignore[reportMissingImports]
    except ImportError:
        return None
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=private)


def _fallback(host: str) -> str:
    labels = host.split(".")
    size = 3 if ".".join(labels[-2:]) in _FALLBACK_TWO_PART else 2
    return ".".join(labels[-size:])


@lru_cache(maxsize=20_000)
def registered_domain(host: str, private: bool = False) -> str:
    """The domain someone registered, e.g. "kyc.sbi-update.co.in" -> "sbi-update.co.in". An IP is returned as is."""
    host = host.casefold().strip(".")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    for suffix in _EXTRA_SUFFIXES:
        if host.endswith(f".{suffix}"):
            return ".".join(host.split(".")[-(suffix.count(".") + 2):])
    extractor = _extractor(private)
    if extractor is None:
        return _fallback(host)
    parts = extractor(host)
    found = getattr(parts, "top_domain_under_public_suffix", None) or getattr(parts, "registered_domain", "")
    # A bare suffix or an unknown ending has no registered domain in the list; keep the old reading.
    return found or _fallback(host)


def using_public_suffix_list() -> bool:
    return _extractor(False) is not None
