"""Optional reputation lookups. Off by default; turned on with --enrich and API keys in the environment.

Only lookups are made: nothing is uploaded or submitted for scanning, and the URL itself is never visited.
  VT_API_KEY         VirusTotal v3: URL and file-hash reputation
  ABUSEIPDB_API_KEY  AbuseIPDB v2: reputation of the originating IP
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

from .parser import ParsedEmail

TIMEOUT = 10


@dataclass
class Reputation:
    source: str
    indicator: str
    malicious: int | None  # engines flagging it (VirusTotal) or abuse confidence 0-100 (AbuseIPDB)
    detail: str


Fetch = Callable[[str, dict[str, str]], dict]


def _fetch(url: str, headers: dict[str, str]) -> dict:
    req = urllib.request.Request(url, headers={**headers, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 - fixed https API hosts
        return json.loads(resp.read().decode("utf-8"))


def enrich(mail: ParsedEmail, fetch: Fetch = _fetch, env: dict[str, str] | None = None) -> list[Reputation]:
    env = dict(os.environ) if env is None else env
    results: list[Reputation] = []
    vt_key, abuse_key = env.get("VT_API_KEY"), env.get("ABUSEIPDB_API_KEY")

    if vt_key:
        for url in sorted({link.url for link in mail.links}):
            url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            results.append(_vt(fetch, f"https://www.virustotal.com/api/v3/urls/{url_id}", vt_key, url))
        for att in mail.attachments:
            results.append(_vt(fetch, f"https://www.virustotal.com/api/v3/files/{att.sha256}", vt_key, att.sha256))

    origin = next((h.ip for h in mail.hops if h.ip and not _private(h.ip)), None)
    if abuse_key and origin:
        try:
            data = fetch(
                f"https://api.abuseipdb.com/api/v2/check?ipAddress={origin}&maxAgeInDays=90", {"Key": abuse_key}
            )["data"]
            results.append(
                Reputation(
                    "AbuseIPDB",
                    origin,
                    data.get("abuseConfidenceScore"),
                    f"{data.get('totalReports', 0)} reports, ISP {data.get('isp', '?')}",
                )
            )
        except (urllib.error.URLError, KeyError, ValueError) as exc:
            results.append(Reputation("AbuseIPDB", origin, None, f"lookup failed: {exc}"))
    return results


def _vt(fetch: Fetch, api_url: str, key: str, indicator: str) -> Reputation:
    try:
        stats = fetch(api_url, {"x-apikey": key})["data"]["attributes"]["last_analysis_stats"]
        return Reputation(
            "VirusTotal",
            indicator,
            stats.get("malicious", 0),
            f"{stats.get('malicious', 0)} malicious, {stats.get('suspicious', 0)} suspicious, "
            f"{stats.get('harmless', 0)} harmless",
        )
    except urllib.error.HTTPError as exc:
        detail = "not seen by VirusTotal" if exc.code == 404 else f"HTTP {exc.code}"
        return Reputation("VirusTotal", indicator, None, detail)
    except (urllib.error.URLError, KeyError, ValueError) as exc:
        return Reputation("VirusTotal", indicator, None, f"lookup failed: {exc}")


INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]


def _private(ip: str) -> bool:
    """True for hops inside a network (RFC 1918, CGNAT, loopback, link-local): nothing to look up there."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return addr.is_loopback or addr.is_link_local or any(addr in net for net in INTERNAL_NETS)
