"""Parse a raw .eml message into the fields an analyst looks at. Attachments are hashed, never opened."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr

from .urls import Link, extract_links

AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
RECEIVED_FROM_RE = re.compile(r"\bfrom\s+(\S+)", re.IGNORECASE)
RECEIVED_BY_RE = re.compile(r"\bby\s+(\S+)", re.IGNORECASE)
IPV4_RE = re.compile(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?")


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class Hop:
    from_host: str
    by_host: str
    ip: str | None


@dataclass
class ParsedEmail:
    subject: str
    from_name: str
    from_address: str
    reply_to: list[str]
    return_path: str
    date: str
    message_id: str
    auth: dict[str, str]  # {"spf": "pass", "dkim": "fail", "dmarc": "none"}
    hops: list[Hop]  # oldest (origin) first
    text: str
    html: str
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)


def parse_eml(data: bytes) -> ParsedEmail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(data)

    from_name, from_address = parseaddr(str(msg.get("From", "")))
    reply_to = [addr for _, addr in getaddresses([str(v) for v in msg.get_all("Reply-To", [])]) if addr]
    return_path = parseaddr(str(msg.get("Return-Path", "")))[1]

    text_parts, html_parts, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append(
                Attachment(
                    filename=filename or "(no name)",
                    content_type=part.get_content_type(),
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                )
            )
        elif part.get_content_type() == "text/plain":
            text_parts.append(_text_of(part))
        elif part.get_content_type() == "text/html":
            html_parts.append(_text_of(part))

    text, html = "\n".join(text_parts), "\n".join(html_parts)
    return ParsedEmail(
        subject=str(msg.get("Subject", "")),
        from_name=from_name,
        from_address=from_address.lower(),
        reply_to=[a.lower() for a in reply_to],
        return_path=return_path.lower(),
        date=str(msg.get("Date", "")),
        message_id=str(msg.get("Message-ID", "")),
        auth=_auth_results(msg),
        hops=_hops(msg),
        text=text,
        html=html,
        links=extract_links(text, html),
        attachments=attachments,
    )


def _text_of(part: EmailMessage) -> str:
    try:
        return part.get_content()
    except (LookupError, UnicodeDecodeError):
        return (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")


def _auth_results(msg: EmailMessage) -> dict[str, str]:
    """Results from the top-most Authentication-Results header, the one our own gateway added."""
    results: dict[str, str] = {}
    headers = msg.get_all("Authentication-Results", [])
    if headers:
        for mech, result in AUTH_RE.findall(str(headers[0])):
            results.setdefault(mech.lower(), result.lower())
    if "spf" not in results and msg.get("Received-SPF"):
        results["spf"] = str(msg["Received-SPF"]).split()[0].lower()
    return results


def _hops(msg: EmailMessage) -> list[Hop]:
    hops = []
    for raw in reversed(msg.get_all("Received", [])):
        raw = " ".join(str(raw).split())
        from_m, by_m = RECEIVED_FROM_RE.search(raw), RECEIVED_BY_RE.search(raw)
        ip_m = IPV4_RE.search(raw.split(" by ")[0]) if " by " in raw else None
        hops.append(
            Hop(
                from_host=from_m.group(1) if from_m else "?",
                by_host=by_m.group(1).rstrip(";") if by_m else "?",
                ip=ip_m.group(1) if ip_m else None,
            )
        )
    return hops
