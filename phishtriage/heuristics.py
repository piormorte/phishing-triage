"""The checks an analyst runs by hand on a reported email, as code.

Each check returns findings with points; the total decides the verdict. Weights are deliberately
simple and documented in docs/heuristics.md so an analyst can see why a verdict was given.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .parser import ParsedEmail
from .urls import SHORTENERS, domain_of_address, domain_shown_in_text, is_ip, registrable_domain

PHISHING_THRESHOLD = 50
SUSPICIOUS_THRESHOLD = 25

EXECUTABLE_EXT = {
    ".exe",
    ".scr",
    ".com",
    ".pif",
    ".js",
    ".jse",
    ".vbs",
    ".vbe",
    ".wsf",
    ".hta",
    ".bat",
    ".cmd",
    ".ps1",
    ".lnk",
    ".msi",
    ".jar",
    ".cpl",
    ".chm",
    ".iso",
    ".img",
    ".vhd",
    ".vhdx",
    ".one",
}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".xlam", ".dotm"}
HTML_EXT = {".html", ".htm", ".shtml", ".svg"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".gz", ".cab"}
DECOY_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}

URGENCY = [
    "urgent",
    "immediately",
    "within 24 hours",
    "account will be suspended",
    "suspended",
    "final notice",
    "unusual sign-in",
    "unusual activity",
    "action required",
    "overdue",
    "expire",
    "urgente",
    "imediatamente",
    "suspensa",
    "bloqueada",
    "atividade incomum",
    "último aviso",
]
CREDENTIAL_ASK = [
    "verify your account",
    "confirm your identity",
    "confirm your password",
    "update your password",
    "enter your password",
    "sign in to verify",
    "login to restore",
    "validate your credentials",
    "verifique sua conta",
    "confirme sua senha",
    "atualize sua senha",
    "confirme seus dados",
]


@dataclass
class Finding:
    id: str
    title: str
    points: int
    evidence: list[str] = field(default_factory=list)
    attack: str = ""  # MITRE ATT&CK technique the finding relates to

    @property
    def severity(self) -> str:
        return "high" if self.points >= 25 else "medium" if self.points >= 10 else "low"


@dataclass
class Verdict:
    label: str
    score: int
    findings: list[Finding]


def analyze(mail: ParsedEmail) -> Verdict:
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(mail))
    findings.sort(key=lambda f: -f.points)
    score = min(sum(f.points for f in findings), 100)
    if score >= PHISHING_THRESHOLD:
        label = "likely phishing"
    elif score >= SUSPICIOUS_THRESHOLD:
        label = "suspicious"
    else:
        label = "no strong indicators"
    return Verdict(label=label, score=score, findings=findings)


# --- sender checks ----------------------------------------------------------


def check_authentication(mail: ParsedEmail) -> list[Finding]:
    if not mail.auth:
        return [
            Finding(
                "auth-missing",
                "No SPF/DKIM/DMARC results in the headers",
                5,
                ["no Authentication-Results header; check the gateway logs"],
            )
        ]
    points = {
        "dmarc": {"fail": 30, "none": 5, "permerror": 10, "temperror": 0},
        "spf": {"fail": 20, "softfail": 10, "none": 5, "permerror": 10, "neutral": 5},
        "dkim": {"fail": 15, "none": 5, "permerror": 10, "neutral": 5},
    }
    findings = []
    for mech in ("dmarc", "spf", "dkim"):
        result = mail.auth.get(mech)
        if result is None:
            continue
        p = points[mech].get(result, 0)
        if p:
            findings.append(
                Finding(
                    f"{mech}-{result}",
                    f"{mech.upper()} result: {result}",
                    p,
                    [f"{mech}={result} in Authentication-Results"],
                    "T1684.002",
                )
            )
    return findings


def check_reply_to(mail: ParsedEmail) -> list[Finding]:
    sender = domain_of_address(mail.from_address)
    other = [a for a in mail.reply_to if domain_of_address(a) != sender]
    if sender and other:
        return [
            Finding(
                "reply-to-mismatch",
                "Replies go to a different domain than the sender",
                20,
                [f"From: {mail.from_address}", *[f"Reply-To: {a}" for a in other]],
                "T1566",
            )
        ]
    return []


def check_return_path(mail: ParsedEmail) -> list[Finding]:
    sender, bounce = domain_of_address(mail.from_address), domain_of_address(mail.return_path)
    if sender and bounce and sender != bounce:
        # Common for legitimate bulk mail (bounces go to the email provider), so it weighs little.
        return [
            Finding(
                "return-path-mismatch",
                "Return-Path domain differs from the From domain",
                5,
                [f"From: {mail.from_address}", f"Return-Path: {mail.return_path}"],
            )
        ]
    return []


def check_display_name(mail: ParsedEmail) -> list[Finding]:
    m = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", mail.from_name or "")
    if m and registrable_domain(m.group(1)) != domain_of_address(mail.from_address):
        return [
            Finding(
                "display-name-spoof",
                "Display name shows a different email address",
                25,
                [f'display name "{mail.from_name}" but the real address is {mail.from_address}'],
                "T1684.002",
            )
        ]
    return []


# --- link checks ------------------------------------------------------------


def check_links(mail: ParsedEmail) -> list[Finding]:
    mismatch, ip_hosts, puny, short = [], [], [], []
    for link in mail.links:
        host = link.host
        if not host:
            continue
        shown = domain_shown_in_text(link.text)
        if shown and shown != registrable_domain(host):
            mismatch.append(f'text "{link.text}" goes to {host}')
        if is_ip(host):
            ip_hosts.append(link.url)
        if "xn--" in host:
            puny.append(host)
        if registrable_domain(host) in SHORTENERS or host in SHORTENERS:
            short.append(link.url)

    findings = []
    if mismatch:
        findings.append(
            Finding("link-text-mismatch", "Link text shows one domain but points to another", 25, mismatch, "T1566.002")
        )
    if ip_hosts:
        findings.append(Finding("link-ip-address", "Link points to a raw IP address", 20, ip_hosts, "T1566.002"))
    if puny:
        findings.append(
            Finding("link-punycode", "Link uses a punycode (look-alike) domain", 20, sorted(set(puny)), "T1566.002")
        )
    if short:
        findings.append(Finding("link-shortener", "Link hidden behind a URL shortener", 10, short, "T1566.002"))
    return findings


# --- attachment checks ------------------------------------------------------


def _extensions(filename: str) -> list[str]:
    parts = filename.lower().split(".")
    return ["." + p for p in parts[1:]]


def check_attachments(mail: ParsedEmail) -> list[Finding]:
    findings = []
    for att in mail.attachments:
        exts = _extensions(att.filename)
        last = exts[-1] if exts else ""
        label = f"{att.filename} (sha256 {att.sha256[:16]}...)"
        if last in EXECUTABLE_EXT:
            findings.append(
                Finding("attachment-executable", "Executable or disk-image attachment", 35, [label], "T1566.001")
            )
        elif last in MACRO_EXT:
            findings.append(Finding("attachment-macro", "Macro-enabled Office attachment", 25, [label], "T1566.001"))
        elif last in HTML_EXT:
            findings.append(
                Finding(
                    "attachment-html",
                    "HTML/SVG attachment (credential page or HTML smuggling)",
                    25,
                    [label],
                    "T1566.001",
                )
            )
        elif last in ARCHIVE_EXT:
            findings.append(
                Finding(
                    "attachment-archive",
                    "Archive attachment (can hide its content from scanners)",
                    10,
                    [label],
                    "T1566.001",
                )
            )
        if len(exts) >= 2 and exts[-2] in DECOY_EXT and last not in DECOY_EXT:
            findings.append(
                Finding(
                    "attachment-double-extension",
                    "Double extension hides the real file type",
                    15,
                    [att.filename],
                    "T1036.007",
                )
            )
    return findings


# --- content checks ---------------------------------------------------------


def _body(mail: ParsedEmail) -> str:
    html_text = re.sub(r"<[^>]+>", " ", mail.html)
    return " ".join(f"{mail.subject} {mail.text} {html_text}".lower().split())


def check_language(mail: ParsedEmail) -> list[Finding]:
    body = _body(mail)
    findings = []
    urgent = [w for w in URGENCY if w in body]
    if len(urgent) >= 2:
        findings.append(Finding("urgency-language", "Pressure or urgency language", 10, urgent))
    asks = [w for w in CREDENTIAL_ASK if w in body]
    if asks:
        findings.append(Finding("credential-request", "Asks the reader to enter or confirm credentials", 15, asks))
    return findings


CHECKS = [
    check_authentication,
    check_reply_to,
    check_return_path,
    check_display_name,
    check_links,
    check_attachments,
    check_language,
]
