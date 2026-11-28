"""What the website HTML model reads, the same in training and in the app. Static: nothing is fetched or run.

- ``engineered(dom, url)``: structural, form, link, resource, script and brand facts. With the page's address, links and
  form targets are compared with it; without one (``url=None``) those comparisons use the page's own most-linked domain
  and the ``url_known`` flag is 0. Training hides the address for a fixed share of pages so the model handles both.
- ``model_text(dom)``: title, description, visible text and form field names, with addresses and numbers masked.
"""

from __future__ import annotations

import math
import re
from collections import Counter

from src.html_detection.dom import Dom, host_of

URLISH = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
EMAIL = re.compile(r"[\w.+'-]+@[\w-]+(?:\.[\w-]+)+")
NUMBER = re.compile(r"\d+")
SPACE = re.compile(r"\s+")
BRANDS = ("paypal", "apple", "icloud", "microsoft", "office", "outlook", "onedrive", "sharepoint", "amazon", "netflix", "google", "gmail",
          "facebook", "instagram", "whatsapp", "meta", "dhl", "fedex", "usps", "chase", "wells fargo", "bank of america", "citibank", "hsbc",
          "docusign", "dropbox", "adobe", "linkedin", "ebay", "coinbase", "binance", "metamask", "trezor", "ledger", "steam", "roblox",
          "naver", "yahoo", "aol", "att", "verizon", "spotify", "disney", "booking", "airbnb", "rakuten", "mercari", "aeon", "smbc", "mufg",
          "sbi", "hdfc", "icici", "irs", "hmrc", "robinhood", "telegram", "discord", "twitter", "x.com")
CREDENTIAL_WORDS = ("password", "passcode", "sign in", "signin", "log in", "login", "verify", "verification", "account", "security code",
                    "one-time", "otp", "pin", "ssn", "card number", "cvv", "expiry", "wallet", "seed phrase", "recovery phrase", "private key")
URGENCY_WORDS = ("suspended", "locked", "unusual activity", "confirm your", "update your", "expire", "immediately", "within 24", "restricted",
                 "unauthorized", "limited", "action required")
FREE_HOSTS = ("weebly", "wixsite", "web.app", "firebaseapp", "pages.dev", "github.io", "netlify.app", "vercel.app", "blogspot", "000webhost",
              "glitch.me", "herokuapp", "workers.dev", "repl.co", "ngrok", "sites.google", "godaddysites", "square.site", "webflow.io",
              "ipfs", "r2.dev", "framer", "duckdns", "azurewebsites", "blob.core.windows.net", "amazonaws", "googleapis")

FEATURE_NAMES = [
    "url_known", "log_html_chars", "log_text_chars", "n_tags_log", "distinct_tags", "max_depth", "title_chars", "n_links_log",
    "links_external_ratio", "links_null_ratio", "links_display_mismatch", "n_link_domains", "mailto_links", "n_forms", "password_inputs",
    "email_or_user_inputs", "card_inputs", "n_inputs", "hidden_inputs", "form_action_external", "form_action_empty_or_self",
    "form_action_php", "form_action_mailto", "form_posts", "scriptless_inputs", "n_iframes", "iframes_external", "script_srcs",
    "scripts_external_ratio", "inline_scripts", "inline_script_chars_log", "js_redirect", "js_obfuscation", "js_keylogging",
    "meta_refresh", "stylesheets", "stylesheets_external_ratio", "images", "images_external_ratio", "favicon_external",
    "hidden_elements", "title_brand_not_in_host", "text_brand_mentions", "brand_in_host", "credential_words", "urgency_words",
    "copyright", "privacy_or_terms_links", "free_host", "host_is_ip", "host_depth", "data_uri_images", "base_tag", "truncated",
]


def _base(host: str) -> str:
    parts = [part for part in host.split(".") if part]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "ac", "or", "ne", "go", "org", "gov", "edu"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def page_host(dom: Dom, url: str | None) -> tuple[str, bool]:
    host = host_of(url) if url else ""
    if host:
        return host, True
    counted = Counter(_base(host_of(link.href)) for link in dom.links if link.href.startswith(("http://", "https://", "//")))
    counted.pop("", None)
    return (counted.most_common(1)[0][0] if counted else ""), False


def _external(target: str, base: str, url: str | None) -> bool:
    if not target or target.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
        return False
    host = host_of(target, url)
    return bool(host and base and _base(host) != base)


def engineered(dom: Dom, url: str | None = None, html_chars: int | None = None) -> dict[str, float]:
    host, known = page_host(dom, url)
    base = _base(host) if host else ""
    links = dom.links
    absolute = [link for link in links if link.href.startswith(("http://", "https://", "//"))]
    null = [link for link in links if not link.href or link.href in ("#", "#!") or link.href.casefold().startswith("javascript:")]
    mismatch = 0
    for link in links:
        shown = link.text.casefold()
        if re.search(r"[a-z0-9-]+\.[a-z]{2,}", shown) and " " not in shown.strip():
            shown_host = host_of(shown if "://" in shown else "http://" + shown)
            target = host_of(link.href, url)
            if shown_host and target and _base(shown_host) != _base(target):
                mismatch += 1
    inputs = [kind for form in dom.forms for kind in form.inputs]
    names = " ".join(name for form in dom.forms for name in form.names)
    actions = [form.action for form in dom.forms if form.method != "script"]
    text = dom.text.casefold()
    title = dom.title.casefold()
    title_brands = [brand for brand in BRANDS if re.search(rf"\b{re.escape(brand)}\b", title)]
    in_host = [brand for brand in BRANDS if brand.replace(" ", "") in host.replace("-", "")]
    link_texts = " ".join(link.text.casefold() for link in links[:500])
    n_scripts = len(dom.script_srcs)
    values = {
        "url_known": float(known),
        "log_html_chars": math.log1p(html_chars or 0),
        "log_text_chars": math.log1p(len(dom.text)),
        "n_tags_log": math.log1p(sum(dom.tags.values())),
        "distinct_tags": min(len(dom.tags), 80),
        "max_depth": min(dom.max_depth, 200),
        "title_chars": min(len(dom.title), 300),
        "n_links_log": math.log1p(len(links)),
        "links_external_ratio": sum(_external(link.href, base, url) for link in links) / max(1, len(links)),
        "links_null_ratio": len(null) / max(1, len(links)),
        "links_display_mismatch": min(mismatch, 10),
        "n_link_domains": min(len({_base(host_of(link.href)) for link in absolute} - {""}), 50),
        "mailto_links": min(sum(link.href.casefold().startswith("mailto:") for link in links), 10),
        "n_forms": min(len(actions), 10),
        "password_inputs": min(inputs.count("password"), 5),
        "email_or_user_inputs": min(inputs.count("email") + sum(word in names for word in ("user", "email", "login", "account", "phone")), 10),
        "card_inputs": float(any(word in names for word in ("card", "cvv", "cvc", "expir", "ccnum", "cc-number"))),
        "n_inputs": min(len(inputs), 50),
        "hidden_inputs": min(dom.hidden_inputs, 30),
        "form_action_external": sum(_external(action, base, url) for action in actions),
        "form_action_empty_or_self": sum(action in ("", "#") or action.casefold().startswith("javascript:") for action in actions),
        "form_action_php": sum(".php" in action.casefold() for action in actions),
        "form_action_mailto": sum(action.casefold().startswith("mailto:") for action in actions),
        "form_posts": sum(form.method == "post" for form in dom.forms),
        "scriptless_inputs": float(any(form.method == "script" for form in dom.forms)),
        "n_iframes": min(len(dom.iframes), 20),
        "iframes_external": sum(_external(src, base, url) for src in dom.iframes),
        "script_srcs": min(n_scripts, 100),
        "scripts_external_ratio": sum(_external(src, base, url) for src in dom.script_srcs) / max(1, n_scripts),
        "inline_scripts": min(dom.inline_scripts, 100),
        "inline_script_chars_log": math.log1p(dom.inline_script_chars),
        "js_redirect": float(dom.js_redirect),
        "js_obfuscation": min(dom.js_obfuscation, 50),
        "js_keylogging": float(dom.js_keylogging),
        "meta_refresh": float(dom.meta_refresh is not None),
        "stylesheets": min(len(dom.stylesheets), 50),
        "stylesheets_external_ratio": sum(_external(href, base, url) for href in dom.stylesheets) / max(1, len(dom.stylesheets)),
        "images": min(len(dom.images), 200),
        "images_external_ratio": sum(_external(src, base, url) for src in dom.images) / max(1, len(dom.images)),
        "favicon_external": float(bool(dom.favicon) and _external(dom.favicon or "", base, url)),
        "hidden_elements": min(dom.hidden_elements, 100),
        "title_brand_not_in_host": float(bool(title_brands) and bool(host) and not any(brand.replace(" ", "") in host for brand in title_brands)),
        "text_brand_mentions": min(sum(brand in text[:20000] for brand in BRANDS), 20),
        "brand_in_host": float(bool(in_host)),
        "credential_words": min(sum(text.count(word) for word in CREDENTIAL_WORDS) + sum(title.count(word) for word in CREDENTIAL_WORDS), 50),
        "urgency_words": min(sum(text.count(word) for word in URGENCY_WORDS), 20),
        "copyright": float("©" in dom.text or "copyright" in text),
        "privacy_or_terms_links": float(any(word in link_texts for word in ("privacy", "terms", "cookie", "impressum", "legal"))),
        "free_host": float(any(item in host for item in FREE_HOSTS)),
        "host_is_ip": float(bool(re.fullmatch(r"[\d.]+", host))),
        "host_depth": min(host.count("."), 10),
        "data_uri_images": min(sum(src.startswith("data:") for src in dom.images), 50),
        "base_tag": float(dom.base_href is not None),
        "truncated": float(dom.truncated),
    }
    return {name: float(values[name]) for name in FEATURE_NAMES}


def model_text(dom: Dom, max_chars: int = 6000) -> str:
    names = " ".join(name for form in dom.forms for name in form.names)[:500]
    description = dom.meta.get("description", "")
    text = f"{dom.title} \n {description} \n {names} \n {dom.text[:max_chars]}"
    text = EMAIL.sub(" emailtoken ", text)
    text = URLISH.sub(" urltoken ", text)
    text = NUMBER.sub("0", text)
    return SPACE.sub(" ", text).strip().casefold()


def markup_text(dom: Dom) -> str:
    """The page's markup vocabulary (class, id and input names, script and form-target files, generator), space-joined."""
    return " ".join(dom.markup)


def indicators(dom: Dom, url: str | None = None) -> list[str]:
    """Plain-language facts for the result screen. Evidence for a person, not part of the score."""
    facts = engineered(dom, url)
    out = []
    if facts["password_inputs"]:
        out.append("The page asks for a password.")
    if facts["card_inputs"]:
        out.append("The page asks for card details.")
    if facts["form_action_external"]:
        out.append("A form sends what you type to a different domain.")
    if facts["form_action_mailto"]:
        out.append("A form emails what you type to someone.")
    if facts["title_brand_not_in_host"] and facts["url_known"]:
        out.append("The page title names a brand that the page's address doesn't belong to.")
    if facts["links_display_mismatch"]:
        out.append("Some links show one address but go to another.")
    if facts["js_redirect"] or facts["meta_refresh"]:
        out.append("The page sends visitors on to another address automatically.")
    if facts["js_obfuscation"] >= 3:
        out.append("Its scripts decode hidden code (eval, atob, unescape).")
    if facts["js_keylogging"]:
        out.append("A script listens to every key pressed.")
    if facts["iframes_external"]:
        out.append("It embeds pages from other domains.")
    if facts["links_null_ratio"] > 0.5 and facts["n_links_log"] > 1:
        out.append("Most of its links go nowhere.")
    if facts["free_host"]:
        out.append("It is hosted on a free site builder or cloud host, where anyone can publish.")
    return out
