"""Each check on its own: one email that must trigger it and one that must not."""

import pytest

from phishtriage.heuristics import analyze
from phishtriage.urls import Link

from .conftest import attachment


def ids(mail):
    return {f.id for f in analyze(mail).findings}


def test_clean_mail_has_no_findings(make_mail):
    verdict = analyze(make_mail())
    assert verdict.findings == [] and verdict.label == "no strong indicators"


@pytest.mark.parametrize(
    ("auth", "expected"),
    [
        ({"spf": "fail", "dkim": "pass", "dmarc": "pass"}, "spf-fail"),
        ({"spf": "softfail", "dkim": "pass", "dmarc": "pass"}, "spf-softfail"),
        ({"spf": "pass", "dkim": "fail", "dmarc": "pass"}, "dkim-fail"),
        ({"spf": "pass", "dkim": "pass", "dmarc": "fail"}, "dmarc-fail"),
        ({}, "auth-missing"),
    ],
)
def test_authentication(make_mail, auth, expected):
    assert expected in ids(make_mail(auth=auth))


def test_reply_to_mismatch(make_mail):
    assert "reply-to-mismatch" in ids(make_mail(reply_to=["help@freemail.example"]))
    assert "reply-to-mismatch" not in ids(make_mail(reply_to=["team@mail.northwind.example"]))


def test_return_path_mismatch_weighs_little(make_mail):
    verdict = analyze(make_mail(return_path="bounce@esp.example"))
    assert [f.id for f in verdict.findings] == ["return-path-mismatch"]
    assert verdict.label == "no strong indicators"


def test_display_name_spoof(make_mail):
    assert "display-name-spoof" in ids(make_mail(from_name="ceo@northwind.example", from_address="x@evil.example"))
    assert "display-name-spoof" not in ids(make_mail(from_name="carlos@northwind.example"))


def test_link_text_mismatch(make_mail):
    bad = make_mail(html='<a href="https://login.evil.example/">https://www.northwind.example/</a>')
    good = make_mail(html='<a href="https://www.northwind.example/news">www.northwind.example</a>')
    plain = make_mail(html='<a href="https://anything.example/">Click here</a>')
    assert "link-text-mismatch" in ids(bad)
    assert "link-text-mismatch" not in ids(good)
    assert "link-text-mismatch" not in ids(plain)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://203.0.113.45/login", "link-ip-address"),
        ("https://xn--nrthwind-5za.example/", "link-punycode"),
        ("https://bit.ly/abc", "link-shortener"),
    ],
)
def test_link_checks(make_mail, url, expected):
    assert expected in ids(make_mail(links=[Link(url=url, text=None, source="text")]))


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("update.exe", {"attachment-executable"}),
        ("invoice.pdf.exe", {"attachment-executable", "attachment-double-extension"}),
        ("scan.iso", {"attachment-executable"}),
        ("budget.xlsm", {"attachment-macro"}),
        ("payment.pdf.html", {"attachment-html", "attachment-double-extension"}),
        ("files.zip", {"attachment-archive"}),
        ("report.pdf", set()),
        ("photo.final.jpg", set()),
    ],
)
def test_attachments(make_mail, filename, expected):
    found = {i for i in ids(make_mail(attachments=[attachment(filename)])) if i.startswith("attachment")}
    assert found == expected


def test_language(make_mail):
    pressure = make_mail(subject="URGENT: action required", text="Your account will be suspended immediately.")
    creds = make_mail(text="Please verify your account by signing in.")
    pt = make_mail(subject="Conta bloqueada", text="Urgente: confirme sua senha imediatamente.")
    assert "urgency-language" in ids(pressure)
    assert "credential-request" in ids(creds)
    assert {"urgency-language", "credential-request"} <= ids(pt)
    assert not {"urgency-language", "credential-request"} & ids(make_mail(text="The invoice is attached."))


def test_score_is_capped_and_thresholds(make_mail):
    worst = make_mail(
        auth={"spf": "fail", "dkim": "fail", "dmarc": "fail"},
        reply_to=["x@evil.example"],
        attachments=[attachment("a.pdf.exe")],
    )
    verdict = analyze(worst)
    assert verdict.score == 100 and verdict.label == "likely phishing"

    middle = analyze(make_mail(auth={"spf": "softfail", "dkim": "pass", "dmarc": "pass"}, reply_to=["x@evil.example"]))
    assert middle.score == 30 and middle.label == "suspicious"


def test_findings_are_sorted_by_points(make_mail):
    points = [f.points for f in analyze(make_mail(auth={"spf": "softfail", "dkim": "pass", "dmarc": "fail"})).findings]
    assert points == sorted(points, reverse=True)
