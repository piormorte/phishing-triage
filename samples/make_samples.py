"""Build the sample .eml files used by the tests and the README.

Every sample is synthetic: the organizations are fictional (Contoso, Northwind), domains use the
reserved .example TLD (RFC 2606), IPs come from documentation ranges (RFC 5737), and the
"attachments" are a few bytes of harmless text. Run: python samples/make_samples.py
"""

from __future__ import annotations

import hashlib
from email.message import EmailMessage
from pathlib import Path

HERE = Path(__file__).resolve().parent
HARMLESS = b"Harmless placeholder used to test phishing-triage. Not a real file.\n"


def base(subject: str, from_: str, received: list[str], auth: str | None, **headers: str) -> EmailMessage:
    msg = EmailMessage()
    for hop in received:  # top-most first, as a mail server writes them
        msg["Received"] = hop
    if auth:
        msg["Authentication-Results"] = auth
    msg["From"] = from_
    msg["To"] = "ana.silva@northwind.example"
    msg["Subject"] = subject
    msg["Date"] = "Tue, 15 Dec 2026 09:12:44 +0000"
    msg["Message-ID"] = f"<{hashlib.sha1(subject.encode()).hexdigest()[:12]}@{from_.split('@')[-1].rstrip('>')}>"
    for key, value in headers.items():
        msg[key.replace("_", "-")] = value
    return msg


def credential_harvest() -> EmailMessage:
    msg = base(
        "Action required: unusual sign-in to your Contoso Bank account",
        "Contoso Bank Security <security@contoso-bank-alerts.example>",
        [
            "from mail.contoso-bank-alerts.example (unknown [203.0.113.45]) by mx1.northwind.example "
            "with ESMTP id 7F2A1; Tue, 15 Dec 2026 09:12:47 +0000",
        ],
        "mx1.northwind.example; spf=fail smtp.mailfrom=contoso-bank-alerts.example; dkim=none; "
        "dmarc=fail header.from=contoso-bank-alerts.example",
        Reply_To="contoso.support.desk@freemail.example",
        Return_Path="<bounce@bulk-sender.example>",
    )
    msg.set_content(
        "We detected unusual activity on your account. Verify your account within 24 hours or it will be "
        "suspended: https://bit.ly/3xContoso\n"
    )
    msg.add_alternative(
        "<html><body><p>Dear customer,</p>"
        "<p>We detected <b>unusual sign-in</b> activity. To avoid your account being suspended, "
        "please <b>verify your account</b> within 24 hours.</p>"
        '<p><a href="http://203.0.113.45/contoso/login.php">https://www.contoso-bank.example/secure</a></p>'
        '<p>Or use our mobile page: <a href="https://xn--cntoso-bank-n7b.example/m">Contoso mobile</a></p>'
        "<p>Contoso Bank Security Team</p></body></html>",
        subtype="html",
    )
    return msg


def invoice_attachment() -> EmailMessage:
    msg = base(
        "Overdue invoice 4471 - final notice",
        '"billing@northwind.example" <payments@nw-invoices.example>',
        [
            "from smtp.nw-invoices.example (smtp.nw-invoices.example [198.51.100.23]) by mx1.northwind.example "
            "with ESMTPS id 9C3B2; Tue, 15 Dec 2026 09:12:47 +0000",
            "from workstation (unknown [192.168.1.10]) by smtp.nw-invoices.example with ESMTP id 11A0; "
            "Tue, 15 Dec 2026 09:12:40 +0000",
        ],
        "mx1.northwind.example; spf=softfail smtp.mailfrom=nw-invoices.example; dkim=none; dmarc=none",
    )
    msg.set_content(
        "Hello,\n\nInvoice 4471 is overdue. This is the final notice: open the attached payment details "
        "immediately to avoid a late fee.\n\nAccounts Receivable\n"
    )
    msg.add_attachment(HARMLESS, maintype="text", subtype="html", filename="Payment_Details_4471.pdf.html")
    msg.add_attachment(HARMLESS, maintype="application", subtype="octet-stream", filename="Invoice_4471.iso")
    return msg


def legit_newsletter() -> EmailMessage:
    msg = base(
        "Northwind Traders - December product news",
        "Northwind Traders <news@northwind.example>",
        [
            "from mta7.mailer-service.example (mta7.mailer-service.example [198.51.100.80]) by mx1.northwind.example "
            "with ESMTPS id 5D6E7; Tue, 15 Dec 2026 09:12:47 +0000",
        ],
        "mx1.northwind.example; spf=pass smtp.mailfrom=bounces.mailer-service.example; "
        "dkim=pass header.d=northwind.example; dmarc=pass header.from=northwind.example",
        Return_Path="<bounce-8812@bounces.mailer-service.example>",
    )
    msg.set_content("Our December news: https://www.northwind.example/news/december\n")
    msg.add_alternative(
        "<html><body><h1>December news</h1>"
        '<p>Read about our new catalog on <a href="https://www.northwind.example/news/december">'
        "www.northwind.example</a>.</p>"
        '<p><a href="https://www.northwind.example/unsubscribe?id=8812">Unsubscribe</a></p>'
        "</body></html>",
        subtype="html",
    )
    return msg


def legit_internal() -> EmailMessage:
    msg = base(
        "Q4 SOC report",
        "Carlos Mendes <carlos.mendes@northwind.example>",
        [
            "from exch01.northwind.example (exch01.northwind.example [10.0.4.12]) by mx1.northwind.example "
            "with ESMTPS id 2A2B2; Tue, 15 Dec 2026 09:12:47 +0000",
        ],
        "mx1.northwind.example; spf=pass smtp.mailfrom=northwind.example; dkim=pass header.d=northwind.example; "
        "dmarc=pass header.from=northwind.example",
        Return_Path="<carlos.mendes@northwind.example>",
    )
    msg.set_content("Hi Ana,\n\nAttached is the Q4 SOC report we discussed. Comments welcome.\n\nCarlos\n")
    msg.add_attachment(HARMLESS, maintype="application", subtype="pdf", filename="Q4_SOC_report.pdf")
    return msg


SAMPLES = {
    "phish_credential_harvest.eml": credential_harvest,
    "phish_invoice_attachment.eml": invoice_attachment,
    "legit_newsletter.eml": legit_newsletter,
    "legit_internal.eml": legit_internal,
}

if __name__ == "__main__":
    for name, build in SAMPLES.items():
        msg = build()
        # Fixed MIME boundaries so the files are identical on every run.
        for i, part in enumerate(p for p in msg.walk() if p.is_multipart()):
            part.set_boundary(f"==sample-boundary-{i}==")
        (HERE / name).write_bytes(bytes(msg))
        print("wrote", name)
