"""Score a whole URL (host, path and query) with the model from ``train_url_model.py``. Local only.

The older host model (``link_model.py``) reads the host name alone. Phishing often hides in the
path ("/secure/login/verify.php") or in free hosting ("brand-login.weebly.com/..."), so this one
reads the whole address, without the scheme or a leading "www.", which datasets record
inconsistently. It never opens the link.

Weights load with pickle turned off. A missing file means no score, never a low one. The score is
calibrated on a held-out validation split (Platt scaling); see
``evaluation/results/url_model_train.json`` for what that does and does not mean.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import zlib
from pathlib import Path
from urllib.parse import urlsplit

MODEL_PATH = Path(__file__).parent / "url_model.npz"
RESULTS_PATH = Path(__file__).parent / "evaluation" / "results" / "url_model_train.json"
SIZE = 2**20
MAX_PATH_CHARS = 120
MAX_PATH_TOKENS = 30
_TOKEN = re.compile(r"[a-z0-9]+")
_loaded: tuple[object, float] | None = None
_tried = False


def normalize(url: str) -> tuple[str, str]:
    """(host, rest): lower case, no scheme, no leading "www.", no port or user info, no closing slash."""
    text = url.strip()
    if "://" not in text[:12]:
        text = f"http://{text}"
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").casefold().rstrip(".")
    except ValueError:
        return "", ""
    host = host.removeprefix("www.")
    # A closing slash doesn't change the page, and sources record it differently: feeds list "site.in", crawls "site.in/".
    # Left in, it taught the model that a bare domain is phishing.
    rest = (parts.path or "").rstrip("/")
    if parts.query:
        rest += f"?{parts.query}"
    return host, rest.casefold()


def _bucket(value: int, edges: tuple[int, ...]) -> int:
    return next((index for index, edge in enumerate(edges) if value <= edge), len(edges))


def tokens(url: str) -> list[str]:
    """The named features of a URL, before hashing. Kept readable so a score can be explained."""
    host, rest = normalize(url)
    if not host:
        return []
    from backend.text.domains import registered_domain

    out: list[str] = []
    marked = f"^{host}$"
    out += [f"h:{marked[i:i + n]}" for n in (3, 4, 5) for i in range(len(marked) - n + 1)]
    path = rest[:MAX_PATH_CHARS]
    if path:
        out += [f"p:{path[i:i + n]}" for n in (3, 4, 5) for i in range(len(path) - n + 1)]
    labels = host.split(".")
    out += [f"hl:{label}" for label in labels[:-1]]
    domain = registered_domain(host, private=True)
    suffix = domain.split(".", 1)[1] if "." in domain else ""
    out.append(f"tld:{labels[-1]}")
    out.append(f"sfx:{suffix}")
    out += [f"pt:{word}" for word in _TOKEN.findall(rest)[:MAX_PATH_TOKENS]]
    try:
        ipaddress.ip_address(host)
        out.append("f:ip")
    except ValueError:
        pass
    sub_levels = max(0, len(host.split(".")) - len(domain.split(".")))
    out += [
        f"f:hostlen={_bucket(len(host), (8, 12, 16, 20, 25, 30, 40, 60))}",
        f"f:dots={min(host.count('.'), 6)}",
        f"f:hyph={min(host.count('-'), 4)}",
        f"f:hdig={_bucket(sum(ch.isdigit() for ch in host), (0, 2, 5))}",
        f"f:sub={min(sub_levels, 4)}",
        f"f:depth={min(rest.count('/'), 8)}",
        f"f:len={_bucket(len(host) + len(rest), (20, 35, 50, 75, 100, 150, 250))}",
        f"f:query={'?' in rest}",
        f"f:at={'@' in url}",
        f"f:dslash={'//' in rest}",
        f"f:pct={'%' in rest}",
        f"f:puny={'xn--' in host}",
    ]
    return out


def features(url: str) -> list[int]:
    return [zlib.crc32(item.encode("utf-8", "replace")) % SIZE for item in tokens(url)]


def reset() -> None:
    global _loaded, _tried
    _loaded, _tried = None, False


def _load() -> tuple[object, float] | None:
    global _loaded, _tried
    if not _tried:
        _tried = True
        try:
            import numpy as np

            with np.load(MODEL_PATH, allow_pickle=False) as data:
                _loaded = (data["weights"].astype("float32"), float(data["bias"][0]))
        except (OSError, ValueError, KeyError, ImportError):
            _loaded = None
    return _loaded


def raw_score(url: str) -> float | None:
    """The model's own phishing likelihood, 0 to 1, before calibration. None when it can't score."""
    model = _load()
    items = features(url)
    if model is None or not items:
        return None
    weights, bias = model
    margin = bias + float(sum(weights[i] for i in items)) / math.sqrt(len(items))  # type: ignore[index]
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, margin))))


def _platt() -> tuple[float, float] | None:
    try:
        platt = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))["calibration"]["platt"]
        return float(platt["a"]), float(platt["b"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def score_url(url: str) -> float | None:
    """Calibrated phishing probability for a whole URL, or None when the model can't score it."""
    raw = raw_score(url)
    if raw is None:
        return None
    params = _platt()
    if params is None:
        return raw
    a, b = params
    clipped = min(max(raw, 1e-6), 1 - 1e-6)
    margin = a * math.log(clipped / (1 - clipped)) + b
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, margin))))


DEFAULT_COUNT_LINE = 0.66


POPULAR_RESULTS_PATH = Path(__file__).parent / "evaluation" / "results" / "url_popular_calibration.json"


def _popular_fit() -> dict | None:
    try:
        return json.loads(POPULAR_RESULTS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def popular_score(url: str) -> float | None:
    """Calibrated for popular domains, where far fewer links are phishing. None when there is no fit."""
    raw, fit = raw_score(url), _popular_fit()
    if raw is None or fit is None:
        return None
    clipped = min(max(raw, 1e-6), 1 - 1e-6)
    margin = fit["platt"]["a"] * math.log(clipped / (1 - clipped)) + fit["platt"]["b"]
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, margin))))


def moderate_line() -> float:
    """Where the model starts to count as Moderate at most. The same as count_line when none was fitted."""
    try:
        return float(json.loads(RESULTS_PATH.read_text(encoding="utf-8"))["moderate_line"]["value"])
    except (OSError, ValueError, KeyError, TypeError):
        return count_line()


def popular_count_line() -> float | None:
    fit = _popular_fit()
    return float(fit["count_line"]["value"]) if fit else None


def count_line() -> float:
    """Where the URL model starts to count in the risk score, chosen on validation (see the results file)."""
    try:
        return float(json.loads(RESULTS_PATH.read_text(encoding="utf-8"))["count_line"]["value"])
    except (OSError, ValueError, KeyError, TypeError):
        return DEFAULT_COUNT_LINE


POPULAR_PATH = Path(__file__).parent / "popular_domains.txt.gz"
POPULAR_SIZE = 100_000
# Free site builders and tunnels missing from the Public Suffix List's hosting section.
_SHARED_HOSTING = frozenset({
    "weebly.com", "weeblysite.com", "wixsite.com", "000webhostapp.com", "yolasite.com", "webflow.io", "glitch.me",
    "repl.co", "replit.app", "ngrok.io", "ngrok-free.app", "square.site", "godaddysites.com", "mystrikingly.com",
    "jimdosite.com", "azurewebsites.net", "duckdns.org", "ddns.net", "no-ip.org", "framer.website", "my.canva.site",
    "ipfs.io", "dweb.link", "sharepoint.com", "web.core.windows.net", "r2.dev", "surge.sh", "tiiny.site",
})
_popular: frozenset[str] | None = None


def _popular_domains() -> frozenset[str]:
    global _popular
    if _popular is None:
        try:
            import gzip

            lines = gzip.decompress(POPULAR_PATH.read_bytes()).decode("utf-8").splitlines()
            _popular = frozenset(line for line in lines if line and not line.startswith("#"))
        except (OSError, ValueError):
            _popular = frozenset()
    return _popular


def popular_domain(host: str) -> str | None:
    """The registered domain when it is among the most visited (see build_popular_domains.py), else None.

    Hosting suffixes count as public here, so a user's site on a popular platform is not covered.
    """
    from backend.text.domains import registered_domain

    if not host:
        return None
    domain = registered_domain(host, private=True)
    if domain in _SHARED_HOSTING and host.casefold().rstrip(".") not in (domain, f"www.{domain}"):
        # Anyone can make a site under these, so a user's site is not covered by the platform's rank.
        return None
    return domain if domain in _popular_domains() else None
