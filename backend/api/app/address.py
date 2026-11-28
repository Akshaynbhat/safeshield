"""Read a link's address with the host and URL models, and say when the address can't be judged.

Three things are kept apart:
  * whose domain it is (host_kind) - reputation of the operator, not of the page
  * what the URL model says about the address, calibrated for that kind of host
  * whether the address holds evidence at all - a short link, or an ID on a shared platform, doesn't
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from backend.api.app.models import LinkAnalysis, UrlClassification
from backend.text.host_kind import (
    POPULAR,
    SHORTENER,
    USER_CONTENT,
    VETTED,
    HostKind,
    host_kind,
)
from backend.text.link_model import score_host
from backend.text.url_model import (
    count_line,
    moderate_line,
    popular_count_line,
    popular_score,
    score_url,
)

MODEL_CAP, HIGH_FLOOR, MODERATE_TOP, MODERATE_FLOOR = 0.79, 0.6, 0.59, 0.3


@dataclass(frozen=True)
class Address:
    kind: HostKind
    score: float | None
    line: float | None
    unjudgeable: bool
    # At or above this but below ``line`` the model says Moderate at most.
    lower_line: float | None = None

    @property
    def counts(self) -> bool:
        return self.score is not None and self.line is not None and self.score >= self.line

    @property
    def risk(self) -> float:
        """What the model adds to the link risk: nothing, Moderate (0.30-0.59) or High (0.60-0.79), placed in the band by how
        far the score is past its line. Never Critical from the model alone (risk._link needs a strong rule to agree)."""
        from src.url_detection.fusion import in_band

        if self.counts and self.line is not None:
            return in_band(self.score or 0.0, self.line, 1.0, HIGH_FLOOR, MODEL_CAP)
        if self.score is not None and self.lower_line is not None and self.score >= self.lower_line:
            top = self.line if self.line is not None else 1.0
            return in_band(min(self.score, top), self.lower_line, top, MODERATE_FLOOR, MODERATE_TOP)
        return 0.0


def read_address(url: str) -> Address:
    kind = host_kind(url)
    if kind.kind == SHORTENER or (kind.kind == USER_CONTENT and kind.opaque):
        return Address(kind, None, None, True)
    if kind.kind in (POPULAR, VETTED):
        return Address(kind, popular_score(url), popular_count_line(), False)
    if kind.kind == USER_CONTENT:
        # The model never trained on shared platforms (the feeds list bad pages there and nobody lists good ones), and
        # it flags about 15% of genuine ones at the High line. So it can raise Moderate there, never High by itself.
        return Address(kind, score_url(url), None, False, count_line())
    return Address(kind, score_url(url), count_line(), False, moderate_line())


def mark_address(link: LinkAnalysis, url: str | None) -> None:
    """Say who runs the host and whether the address can be judged. Needs no model, so it always runs."""
    last = next((address for address in (link.redirects.final_url, url) if address), None)
    if last:
        kind = host_kind(last)
        link.host_kind, link.host_operator = kind.kind, kind.name
        link.address_unjudgeable = kind.kind == SHORTENER or (kind.kind == USER_CONTENT and kind.opaque)


def score_address(link: LinkAnalysis, url: str | None) -> None:
    """Fill in the models' scores for a link, and for where it led when that was followed."""
    mark_address(link, url)
    hosts = [link.requested_host, link.redirects.final_host]
    scores = [score_host(host) for host in hosts if host and not host.replace(".", "").isdigit()]
    link.model_score = max((value for value in scores if value is not None), default=None)
    read = [read_address(address) for address in dict.fromkeys((url, link.redirects.final_url)) if address]
    if not read:
        return
    # A followed short link is judged by its destination. Otherwise the address that counts most decides.
    judged = [item for item in read if not item.unjudgeable]
    chosen = max(judged, key=lambda item: (item.risk, item.score or 0.0)) if judged else read[-1]
    link.url_model_score = chosen.score
    link.url_model_counts = chosen.risk > 0
    link.url_model_risk = chosen.risk
    addresses = [address for address in dict.fromkeys((url, link.redirects.final_url)) if address]
    link.url_classifier = classify_address(addresses[read.index(chosen)] if chosen in read else addresses[-1], chosen)


def classify_address(url: str, address: Address) -> UrlClassification:
    """The dedicated URL classifier's verdict, and what it adds under the app's host rules (src/url_detection/fusion.py).

    Rule chosen on validation: on popular and vetted domains the older model decides alone, as genuine login and payment
    pages live there; short links and IDs on shared platforms can't be judged; shared platforms reach Moderate at most.
    """
    if os.getenv("URL_CLASSIFIER", "on").casefold() == "off":
        return UrlClassification(status="unavailable", reason="The dedicated URL model is turned off on this server.")
    from src.url_detection.fusion import fuse
    from src.url_detection.inference import classify, to_dict

    popular = address.kind.kind in (POPULAR, VETTED)
    verdict = classify(url, popular=popular)
    contribution = fuse(0.0, verdict, unjudgeable=address.unjudgeable, shared_platform=address.kind.kind == USER_CONTENT, popular=popular).risk
    if verdict.status != "complete":
        note = verdict.reason or "The dedicated URL model didn't run."
    elif address.unjudgeable:
        note = "Not counted: the address is a short link or an ID on a shared platform, which says nothing either way."
    elif popular and verdict.level != "none":
        note = "Not counted: on popular and vetted domains the older URL model decides, as genuine login and payment pages live there."
    elif contribution:
        note = "Counted in the link risk" + (", at Moderate at most because anyone can publish on this platform." if address.kind.kind == USER_CONTENT else ".")
    else:
        note = "Below its lines, so it adds nothing."
    return UrlClassification(**to_dict(verdict), link_risk=round(contribution, 4), counted=contribution > 0, note=note)


def address_risk(url: str) -> float:
    """How risky one address looks on its own, without contacting anything. For picking between several links."""
    from backend.api.app.risk import _link, load_weights
    from backend.text.analysis import analyze_url
    from backend.text.links import investigate_link

    analysis = investigate_link(url, offline_reason="Compared by address only.")
    score_address(analysis, url)
    component = _link(analysis, analyze_url(url), load_weights())
    # A link that can't be judged ranks above one that looks clean.
    return (component.score or 0.0) + (0.01 if analysis.address_unjudgeable else 0.0)
