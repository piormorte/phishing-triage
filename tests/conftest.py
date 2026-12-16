from pathlib import Path

import pytest

from phishtriage.parser import Attachment, Hop, ParsedEmail, parse_eml
from phishtriage.urls import extract_links

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


@pytest.fixture
def sample():
    return lambda name: parse_eml((SAMPLES / name).read_bytes())


@pytest.fixture
def make_mail():
    """A clean, legitimate-looking email; each test overrides only what it checks."""

    def build(**overrides) -> ParsedEmail:
        fields = dict(
            subject="Meeting notes",
            from_name="Carlos Mendes",
            from_address="carlos@northwind.example",
            reply_to=[],
            return_path="carlos@northwind.example",
            date="Tue, 15 Dec 2026 09:12:44 +0000",
            message_id="<1@northwind.example>",
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            hops=[Hop("exch01.northwind.example", "mx1.northwind.example", "10.0.4.12")],
            text="See you tomorrow.",
            html="",
            attachments=[],
        )
        fields.update(overrides)
        mail = ParsedEmail(**fields)
        if "links" not in overrides:
            mail.links = extract_links(mail.text, mail.html)
        return mail

    return build


def attachment(name: str) -> Attachment:
    return Attachment(filename=name, content_type="application/octet-stream", size=10, sha256="ab" * 32)
