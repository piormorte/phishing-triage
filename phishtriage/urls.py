"""URL extraction and domain helpers. Nothing here ever fetches a URL."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

URL_RE = re.compile(r"https?://[^\s<>\"'`\])]+", re.IGNORECASE)
# A domain written as plain text, e.g. the visible text of a link: "www.bank.example/login".
DOMAIN_TEXT_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.IGNORECASE)

# Second-level suffixes where the registrable domain has three labels (bank.com.br, not com.br).
# A full Public Suffix List would be more precise; this keeps the tool dependency-free.
MULTI_LABEL_SUFFIXES = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.br",
    "net.br",
    "org.br",
    "gov.br",
    "com.au",
    "net.au",
    "co.nz",
    "co.jp",
    "com.mx",
    "com.ar",
    "com.pt",
    "co.za",
    "com.es",
    "com.tr",
}

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "ow.ly",
    "cutt.ly",
    "rebrand.ly",
    "s.id",
    "shorturl.at",
    "rb.gy",
    "buff.ly",
    "t.ly",
    "tiny.cc",
}


@dataclass(frozen=True)
class Link:
    url: str
    text: str | None  # visible text of an HTML anchor, None for URLs found in plain text
    source: str  # "html" or "text"

    @property
    def host(self) -> str:
        return host_of(self.url)


def clean_url(url: str) -> str:
    return url.rstrip(".,;:!?")


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def registrable_domain(host: str) -> str:
    """Best-effort registrable domain: mail.bank.example -> bank.example, x.bank.com.br -> bank.com.br."""
    host = host.lower().strip(".")
    if not host or is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def domain_of_address(address: str) -> str:
    return registrable_domain(address.rsplit("@", 1)[-1]) if "@" in address else ""


def defang(url: str) -> str:
    """Make a URL unclickable for reports: https://evil.example/x -> hxxps://evil[.]example/x."""
    parts = urlsplit(url)
    scheme = parts.scheme.replace("http", "hxxp") if parts.scheme else ""
    netloc = parts.netloc.replace(".", "[.]")
    rest = url.split(parts.netloc, 1)[1] if parts.netloc else ""
    return f"{scheme}://{netloc}{rest}" if scheme else url.replace(".", "[.]")


def domain_shown_in_text(text: str | None) -> str | None:
    """Registrable domain a link's visible text claims to go to, if the text looks like a URL or domain."""
    if not text:
        return None
    text = text.strip()
    url = URL_RE.search(text)
    if url:
        return registrable_domain(host_of(clean_url(url.group(0))))
    m = DOMAIN_TEXT_RE.search(text)
    if m and "@" not in text and " " not in text.strip():
        return registrable_domain(m.group(1))
    return None


class _AnchorParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href")
            if href and href.lower().startswith(("http://", "https://")):
                self._href, self._text = href.strip(), []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            text = " ".join("".join(self._text).split()) or None
            self.links.append(Link(url=self._href, text=text, source="html"))
            self._href = None


def extract_links(text: str, html: str) -> list[Link]:
    links: list[Link] = []
    if html:
        parser = _AnchorParser()
        parser.feed(html)
        links.extend(parser.links)
    for body in (text,):
        for m in URL_RE.finditer(body or ""):
            links.append(Link(url=clean_url(m.group(0)), text=None, source="text"))
    seen: set[tuple[str, str | None]] = set()
    unique = []
    for link in links:
        key = (link.url, link.text)
        if key not in seen:
            seen.add(key)
            unique.append(link)
    return unique
