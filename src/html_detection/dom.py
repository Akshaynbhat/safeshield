"""Static reading of an HTML document. Nothing is fetched, rendered or run: scripts and styles are read as text only.

Built on the standard library's tolerant HTMLParser, so broken markup never raises: unclosed tags, stray brackets and
bad entities are taken as they come. Used by both the website HTML model and the email model (for HTML bodies).
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

MAX_HTML_CHARS = 2_000_000
MAX_TEXT_CHARS = 200_000
_SKIP_TEXT = {"script", "style", "noscript", "template", "svg", "head"}
_BLOCK = {"p", "div", "br", "li", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "table", "form", "option", "title"}
_HIDDEN_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0*)?\s*(?:;|$)", re.IGNORECASE)
_REFRESH_URL = re.compile(r"url\s*=\s*['\"]?([^'\";]+)", re.IGNORECASE)
_JS_REDIRECT = re.compile(r"(?:window|document|top|self)\.location(?:\.href)?\s*=|location\.replace\s*\(|location\.assign\s*\(", re.IGNORECASE)
_JS_OBFUSCATION = re.compile(r"\b(?:eval|unescape|atob|fromCharCode|escape)\s*\(", re.IGNORECASE)
_JS_KEYS = re.compile(r"addEventListener\s*\(\s*['\"](?:keydown|keyup|keypress|input)", re.IGNORECASE)
_WS = re.compile(r"\s+")


@dataclass
class Link:
    href: str
    text: str


@dataclass
class Form:
    action: str
    method: str
    inputs: list[str] = field(default_factory=list)  # input types, lower case
    names: list[str] = field(default_factory=list)  # input names, lower case


@dataclass
class Dom:
    title: str = ""
    text: str = ""
    tags: Counter = field(default_factory=Counter)
    links: list[Link] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    iframes: list[str] = field(default_factory=list)
    script_srcs: list[str] = field(default_factory=list)
    inline_script_chars: int = 0
    inline_scripts: int = 0
    stylesheets: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)
    meta_refresh: str | None = None
    hidden_elements: int = 0
    hidden_inputs: int = 0
    base_href: str | None = None
    favicon: str | None = None
    js_redirect: bool = False
    js_obfuscation: int = 0
    js_keylogging: bool = False
    max_depth: int = 0
    truncated: bool = False
    meta: dict[str, str] = field(default_factory=dict)
    markup: list[str] = field(default_factory=list)  # class / id / name tokens, script and form-target file names, generator


MAX_MARKUP_TOKENS = 4000
_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,40}")


def _file(path: str) -> str:
    name = path.split("?", 1)[0].split("#", 1)[0].rstrip("/").rsplit("/", 1)[-1]
    return name[:60].casefold()


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.dom = Dom()
        self._stack: list[str] = []
        self._skip = 0
        self._text: list[str] = []
        self._text_len = 0
        self._title: list[str] = []
        self._in_title = False
        self._link: Link | None = None
        self._link_text: list[str] = []
        self._form: Form | None = None
        self._script: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        values = {name.lower(): (value or "") for name, value in attrs}
        dom = self.dom
        dom.tags[tag] += 1
        if tag not in ("br", "img", "input", "meta", "link", "hr", "source", "area", "base", "col", "embed", "param", "track", "wbr"):
            self._stack.append(tag)
            dom.max_depth = max(dom.max_depth, len(self._stack))
        if tag in _SKIP_TEXT:
            self._skip += 1
        if len(dom.markup) < MAX_MARKUP_TOKENS:
            for attribute, prefix in (("class", "c"), ("id", "i"), ("name", "n")):
                for token in _TOKEN.findall(values.get(attribute, ""))[:8]:
                    dom.markup.append(f"{prefix}_{token.casefold()}")
        style = values.get("style", "")
        if "hidden" in values or (style and _HIDDEN_STYLE.search(style)) or values.get("aria-hidden") == "true":
            dom.hidden_elements += 1
        if tag == "title":
            self._in_title = True
        elif tag == "a":
            self._link = Link(values.get("href", "").strip(), "")
            self._link_text = []
        elif tag == "form":
            self._form = Form(values.get("action", "").strip(), values.get("method", "get").strip().lower())
            dom.forms.append(self._form)
            dom.markup.append(f"a_{_file(self._form.action) or 'none'}")
        elif tag in ("input", "select", "textarea", "button"):
            kind = values.get("type", "text" if tag == "input" else tag).strip().lower()
            if kind == "hidden":
                dom.hidden_inputs += 1
            target = self._form or (dom.forms[-1] if dom.forms else None)
            if target is None:
                # Inputs outside any form still matter (pages that post with script).
                target = Form("", "script")
                dom.forms.append(target)
            target.inputs.append(kind)
            target.names.append((values.get("name", "") + " " + values.get("id", "") + " " + values.get("placeholder", "")).strip().lower())
        elif tag == "iframe" or tag == "frame":
            dom.iframes.append(values.get("src", "").strip())
        elif tag == "script":
            src = values.get("src", "").strip()
            if src:
                dom.script_srcs.append(src)
                dom.markup.append(f"s_{_file(src)}")
            else:
                self._script = []
        elif tag == "link":
            rel = values.get("rel", "").lower()
            if "stylesheet" in rel:
                dom.stylesheets.append(values.get("href", "").strip())
            if "icon" in rel:
                dom.favicon = values.get("href", "").strip()
        elif tag == "img":
            dom.images.append(values.get("src", "").strip())
        elif tag == "meta":
            name = (values.get("name") or values.get("property") or "").lower()
            if values.get("http-equiv", "").lower() == "refresh":
                found = _REFRESH_URL.search(values.get("content", ""))
                dom.meta_refresh = found.group(1).strip() if found else ""
            elif name in ("description", "og:site_name", "og:title", "application-name", "generator", "robots"):
                dom.meta[name] = values.get("content", "")[:300]
                if name == "generator":
                    dom.markup += [f"g_{token.casefold()}" for token in _TOKEN.findall(dom.meta[name])[:3]]
        elif tag == "base":
            dom.base_href = values.get("href", "").strip() or None
        if tag in _BLOCK:
            self._add_text("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in _SKIP_TEXT and self._skip:
            self._skip -= 1
        if tag == "title":
            self._in_title = False
        elif tag == "a" and self._link is not None:
            self._link.text = _WS.sub(" ", "".join(self._link_text)).strip()[:300]
            self.dom.links.append(self._link)
            self._link = None
        elif tag == "form":
            self._form = None
        elif tag == "script" and self._script is not None:
            body = "".join(self._script)
            self.dom.inline_scripts += 1
            self.dom.inline_script_chars += len(body)
            self.dom.js_redirect |= bool(_JS_REDIRECT.search(body))
            self.dom.js_obfuscation += len(_JS_OBFUSCATION.findall(body))
            self.dom.js_keylogging |= bool(_JS_KEYS.search(body))
            self._script = None
        if tag in self._stack:
            while self._stack and self._stack.pop() != tag:
                pass
        if tag in _BLOCK:
            self._add_text("\n")

    def handle_data(self, data: str) -> None:
        if self._script is not None:
            if sum(len(part) for part in self._script) < 200_000:
                self._script.append(data)
            return
        if self._in_title:
            self._title.append(data)
        if self._link is not None:
            self._link_text.append(data)
        if not self._skip:
            self._add_text(data)

    def _add_text(self, data: str) -> None:
        if self._text_len < MAX_TEXT_CHARS:
            self._text.append(data)
            self._text_len += len(data)

    def finish(self) -> Dom:
        if self._link is not None:
            self._link.text = _WS.sub(" ", "".join(self._link_text)).strip()[:300]
            self.dom.links.append(self._link)
        self.dom.title = _WS.sub(" ", "".join(self._title)).strip()[:500]
        lines = (_WS.sub(" ", line).strip() for line in "".join(self._text).split("\n"))
        self.dom.text = "\n".join(line for line in lines if line)[:MAX_TEXT_CHARS]
        return self.dom


def read_html(html: str | bytes | None) -> Dom:
    """Read a page statically. Never raises: empty or unreadable input gives an empty Dom."""
    if not html:
        return Dom()
    if isinstance(html, bytes):
        html = html.decode("utf-8", "replace")
    truncated = len(html) > MAX_HTML_CHARS
    reader = _Reader()
    try:
        reader.feed(html[:MAX_HTML_CHARS])
        reader.close()
    except Exception:  # noqa: BLE001, S110 - malformed input must never stop a reading
        pass
    dom = reader.finish()
    dom.truncated = truncated
    return dom


def host_of(url: str, base: str | None = None) -> str:
    """Lower-case host of a link, resolved against the page address when relative. Empty when it has none."""
    try:
        full = urljoin(base, url) if base else url
        host = urlsplit(full.strip()).hostname or ""
    except ValueError:
        return ""
    return host.casefold().rstrip(".")
