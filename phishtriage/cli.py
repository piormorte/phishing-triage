"""Command line: python -m phishtriage message.eml [--json] [--enrich] [-o report.md]"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .enrich import enrich
from .heuristics import analyze
from .parser import parse_eml
from .report import to_json, to_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phishtriage", description="Triage a reported email (.eml) for phishing.")
    parser.add_argument("eml", type=Path, help="the reported message, saved as .eml")
    parser.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    parser.add_argument(
        "--enrich",
        action="store_true",
        help="look up links, hashes and the origin IP (needs VT_API_KEY and/or ABUSEIPDB_API_KEY)",
    )
    parser.add_argument("-o", "--output", type=Path, help="write the report to this file")
    parser.add_argument(
        "--fail-on",
        choices=["suspicious", "phishing"],
        help="exit with code 2 when the verdict reaches this level (for automation)",
    )
    args = parser.parse_args(argv)

    mail = parse_eml(args.eml.read_bytes())
    verdict = analyze(mail)
    reputations = enrich(mail) if args.enrich else None
    report = (to_json if args.json else to_markdown)(mail, verdict, reputations)

    if args.output:
        args.output.write_text(report, encoding="utf-8")
        print(f"{verdict.label} (score {verdict.score}) -> {args.output}")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        print(report)

    if args.fail_on == "phishing" and verdict.label == "likely phishing":
        return 2
    if args.fail_on == "suspicious" and verdict.label in ("likely phishing", "suspicious"):
        return 2
    return 0
