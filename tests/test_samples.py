"""End to end on the sample messages: parse, analyze, report."""

import json

import pytest

from phishtriage.cli import main
from phishtriage.heuristics import analyze
from phishtriage.report import to_markdown

from .conftest import SAMPLES

EXPECTED = {
    "phish_credential_harvest.eml": (
        "likely phishing",
        {
            "dmarc-fail",
            "link-text-mismatch",
            "link-ip-address",
            "link-punycode",
            "reply-to-mismatch",
            "credential-request",
        },
    ),
    "phish_invoice_attachment.eml": (
        "likely phishing",
        {"attachment-executable", "attachment-html", "attachment-double-extension", "display-name-spoof"},
    ),
    "legit_newsletter.eml": ("no strong indicators", set()),
    "legit_internal.eml": ("no strong indicators", set()),
}


@pytest.mark.parametrize("name", EXPECTED)
def test_sample_verdict(sample, name):
    label, must_have = EXPECTED[name]
    verdict = analyze(sample(name))
    assert verdict.label == label
    assert must_have <= {f.id for f in verdict.findings}


def test_parser_fields(sample):
    mail = sample("phish_credential_harvest.eml")
    assert mail.from_address == "security@contoso-bank-alerts.example"
    assert mail.reply_to == ["contoso.support.desk@freemail.example"]
    assert mail.auth == {"spf": "fail", "dkim": "none", "dmarc": "fail"}
    assert mail.hops[0].ip == "203.0.113.45"
    assert {link.host for link in mail.links} == {"203.0.113.45", "xn--cntoso-bank-n7b.example", "bit.ly"}


def test_attachments_are_hashed_not_opened(sample):
    mail = sample("phish_invoice_attachment.eml")
    assert [a.filename for a in mail.attachments] == ["Payment_Details_4471.pdf.html", "Invoice_4471.iso"]
    assert all(len(a.sha256) == 64 for a in mail.attachments)
    assert mail.hops[0].ip == "192.168.1.10" and mail.hops[-1].ip == "198.51.100.23"


@pytest.mark.parametrize("name", EXPECTED)
def test_markdown_report_is_defanged(sample, name):
    mail = sample(name)
    report = to_markdown(mail, analyze(mail))
    assert "http://" not in report and "https://" not in report


def test_cli_json_and_exit_codes(capsys):
    phish = str(SAMPLES / "phish_invoice_attachment.eml")
    legit = str(SAMPLES / "legit_internal.eml")
    assert main([phish, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "likely phishing" and len(data["iocs"]["sha256"]) == 2
    assert main([phish, "--fail-on", "phishing"]) == 2
    assert main([legit, "--fail-on", "suspicious"]) == 0


def test_cli_writes_file(tmp_path, capsys):
    out = tmp_path / "report.md"
    assert main([str(SAMPLES / "legit_newsletter.eml"), "-o", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("# Phishing triage")
