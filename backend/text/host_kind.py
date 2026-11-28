"""Who runs a link's domain, and who wrote what it shows. These are different questions.

A popular domain says the operator is well known. It says nothing about a page that anyone can
publish there: a Google Form, a GitHub Pages site, a file on Drive. So a host is one of:

  * shortener     - hides the destination, so the address can't be judged. Also a code on a very short domain, such as
                    smsd.in/bc0H1TrpB, which is what a company's own short links look like
  * user_content  - a platform where the page's author is not the platform's owner
  * popular       - one operator's own site, on one of the most visited domains
  * vetted        - a registry that only gives names to checked bodies, such as .gov.in or .bank.in
  * ordinary      - everything else

For user content, ``user_part`` is the piece its author chose (a subdomain or a readable slug), and
``opaque`` is True when the author's part is only an ID, so the address holds no evidence about it.
Nothing here is learned from phishing feeds: feeds list bad pages on these platforms and nobody
lists the good ones, so they would teach that every Google Form is phishing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

from backend.text.analysis import SHORTENER_HOSTS
from backend.text.domains import registered_domain
from backend.text.url_model import normalize, popular_domain

SHORTENER, USER_CONTENT, POPULAR, VETTED, ORDINARY = "shortener", "user_content", "popular", "vetted", "ordinary"

# These make a short link on a subdomain, so the host alone isn't enough.
SHORTENER_SUFFIXES = ("page.link", "app.link")

# The author picks the subdomain.
SUBDOMAIN_PLATFORMS = frozenset({
    "pages.dev", "vercel.app", "github.io", "workers.dev", "netlify.app", "web.app", "firebaseapp.com", "blogspot.com",
    "weebly.com", "weeblysite.com", "wixsite.com", "webflow.io", "jimdofree.com", "jimdosite.com", "glitch.me", "onrender.com",
    "herokuapp.com", "r2.dev", "sharemyhtml.com", "godaddysites.com", "square.site", "framer.website", "framer.app", "replit.app",
    "repl.co", "replit.dev", "surge.sh", "000webhostapp.com", "duckdns.org", "ddns.net", "no-ip.org", "ngrok-free.app", "ngrok.io",
    "ngrok.app", "trycloudflare.com", "yolasite.com", "mystrikingly.com", "azurewebsites.net", "blob.core.windows.net",
    "web.core.windows.net", "gitlab.io", "bitbucket.io", "notion.site", "typeform.com", "wordpress.com", "tumblr.com", "carrd.co",
    "zohopublic.com", "zohopublic.in", "zohosites.com", "sharepoint.com", "amazonaws.com", "digitaloceanspaces.com", "fly.dev",
    "deno.dev", "lovable.app", "bubbleapps.io", "softr.app", "my.canva.site", "filesusr.com", "backblazeb2.com", "wasabisys.com",
    "codesandbox.io", "csb.app", "ipfs.io", "dweb.link", "tiiny.site", "site123.me", "ucraft.net", "webwave.dev", "myshopify.com",
})
# The author's page is in the path. True: it is only an ID. False: the author picks a readable name.
# Notes, clipboard and paste sites (29 November 2026): the address is an ID, and the note behind it is the content. A
# lookalike-free six-letter domain with a code made klipit.in read as a company short link before.
NOTES_HOSTS = frozenset({
    "klipit.in", "pastebin.com", "justpaste.it", "rentry.co", "rentry.org", "controlc.com", "dpaste.org", "dpaste.com", "hastebin.com",
    "hastebin.skyra.pw", "paste.ee", "anotepad.com", "notes.io", "write.as", "pastelink.net", "privatebin.net", "textbin.net",
    "pastes.io", "paste.rs", "ghostbin.site", "telegra.ph", "shrib.com", "cl1p.net", "onlineclipboard.org", "copypaste.me",
})
PATH_PLATFORMS: dict[str, bool] = {
    "docs.google.com": True, "forms.gle": True, "drive.google.com": True, "script.google.com": True, "sites.google.com": False,
    "storage.googleapis.com": False, "firebasestorage.googleapis.com": False, "groups.google.com": False, "forms.office.com": True,
    "forms.cloud.microsoft": True, "1drv.ms": True, "onedrive.live.com": True, "sway.office.com": True, "dropbox.com": True,
    "dl.dropboxusercontent.com": True, "wetransfer.com": True, "we.tl": True, "mediafire.com": True, "mega.nz": True,
    "jotform.com": True, "form.jotform.com": True, "surveymonkey.com": True, "forms.app": False, "tally.so": True,
    "raw.githubusercontent.com": False, "gist.github.com": True, "pastebin.com": True, "telegra.ph": False, "linktr.ee": False,
    "canva.com": True, "t.me": False, "wa.me": True, "s3.amazonaws.com": False, "notion.so": False,
    **{host: True for host in NOTES_HOSTS if host not in ("telegra.ph",)},
}


def is_notes_host(url_or_host: str) -> bool:
    """Whether an address (or a bare host) is on a notes, clipboard or paste site."""
    host = normalize(url_or_host)[0] if "/" in url_or_host or ":" in url_or_host else url_or_host.casefold().removeprefix("www.")
    return host in NOTES_HOSTS
# A stranger can't register under these. A site on them can still be hacked, so they aren't exempt.
VETTED_SUFFIXES = (".gov.in", ".nic.in", ".bank.in", ".fin.in", ".ac.in", ".edu.in", ".res.in", ".mil.in", ".gov", ".gov.uk", ".edu", ".mil")
_READABLE = re.compile(r"[a-z]{3,}")
# A code, not a word: it holds a digit, or capitals inside or after small letters. A six-capital sender header may come first,
# as in kotk.in/KOTAKD/Eg9Cu0, the form Indian regulations ask of short links.
_SHORT_CODE = re.compile(r"^/(?:[a-z]/|[A-Z]{6}/)?(?=[A-Za-z0-9_-]*(?:\d|[a-z][A-Z]|[A-Z]{2}))[A-Za-z0-9_-]{2,14}$")
_SHORT_NAME = 6


@dataclass(frozen=True)
class HostKind:
    kind: str
    # The operator's domain, when known to be a shortener, platform or popular site.
    name: str | None = None
    # The part of the address its author chose, for user content.
    user_part: str = ""
    opaque: bool = False


def _platform_suffix(host: str) -> str | None:
    labels = host.split(".")
    for start in range(1, len(labels) - 1):
        suffix = ".".join(labels[start:])
        if suffix in SUBDOMAIN_PLATFORMS:
            return suffix
    # A private suffix on the Public Suffix List is one where strangers register names.
    private, public = registered_domain(host, private=True), registered_domain(host)
    if private != public and host != public and host != f"www.{public}":
        return private.split(".", 1)[1]
    return None


def _short_code(host: str, url: str) -> bool:
    """Whether an address is a short code on a very short domain.

    Crawls hold almost no such links, as they are followed rather than kept: 81 of 158,096 genuine links in the training
    buckets against 2,028 of 152,767 phishing ones. So the URL model reads the shape itself as phishing (77% flagged),
    while companies use them in ordinary messages. The address can't tell the two apart.
    """
    registered = registered_domain(host)
    if not registered or host not in (registered, f"www.{registered}") or len(registered.split(".", 1)[0]) > _SHORT_NAME:
        return False
    # The path's own capitals matter, and normalize() drops them.
    path = "/" + url.split("://", 1)[-1].partition("/")[2]
    return bool(_SHORT_CODE.match(path))


def host_kind(url: str) -> HostKind:
    host, rest = normalize(url)
    if not host:
        return HostKind(ORDINARY)
    if host in SHORTENER_HOSTS or host.endswith(tuple(f".{item}" for item in SHORTENER_SUFFIXES)):
        return HostKind(SHORTENER, host)
    readable = unquote(rest).split("?", 1)[0]
    if host in PATH_PLATFORMS:
        opaque = PATH_PLATFORMS[host]
        # A platform's own front page is not somebody's page.
        if not readable.strip("/"):
            return HostKind(POPULAR, host) if popular_domain(host) else HostKind(ORDINARY)
        return HostKind(USER_CONTENT, host, "" if opaque else readable.strip("/"), opaque)
    suffix = _platform_suffix(host)
    if suffix:
        author = host[: -len(suffix) - 1]
        part = f"{author}/{readable.strip('/')}".strip("/")
        return HostKind(USER_CONTENT, suffix, part, opaque=not _READABLE.search(part))
    if host.endswith(VETTED_SUFFIXES):
        return HostKind(VETTED, registered_domain(host))
    popular = popular_domain(host)
    if popular:
        return HostKind(POPULAR, popular)
    return HostKind(SHORTENER, host) if _short_code(host, url) else HostKind(ORDINARY)
