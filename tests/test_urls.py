import pytest

from phishtriage.urls import defang, domain_shown_in_text, extract_links, is_ip, registrable_domain


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("mail.bank.example", "bank.example"),
        ("bank.example", "bank.example"),
        ("www.banco.com.br", "banco.com.br"),
        ("a.b.shop.co.uk", "shop.co.uk"),
        ("203.0.113.5", "203.0.113.5"),
        ("", ""),
    ],
)
def test_registrable_domain(host, expected):
    assert registrable_domain(host) == expected


def test_is_ip():
    assert is_ip("198.51.100.1") and is_ip("2001:db8::1") and not is_ip("bank.example")


def test_defang():
    assert defang("https://evil.example/login?a=1") == "hxxps://evil[.]example/login?a=1"
    assert defang("http://203.0.113.45/x") == "hxxp://203[.]0[.]113[.]45/x"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://www.bank.example/secure", "bank.example"),
        ("www.bank.example", "bank.example"),
        ("Click here", None),
        ("Contoso mobile", None),
        ("support@bank.example", None),
        (None, None),
    ],
)
def test_domain_shown_in_text(text, expected):
    assert domain_shown_in_text(text) == expected


def test_extract_links_from_html_and_text():
    html = '<p><a href="https://a.example/x">Read <b>more</b></a> <a href="mailto:x@y.example">mail</a></p>'
    text = "Also see https://b.example/y."
    links = extract_links(text, html)
    assert [(link.url, link.text, link.source) for link in links] == [
        ("https://a.example/x", "Read more", "html"),
        ("https://b.example/y", None, "text"),
    ]


def test_extract_links_deduplicates():
    links = extract_links("https://a.example https://a.example", "")
    assert len(links) == 1
