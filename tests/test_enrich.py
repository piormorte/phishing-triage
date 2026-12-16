"""Reputation lookups with a fake HTTP layer: no network, no API keys needed."""

import io
import urllib.error

from phishtriage.enrich import enrich
from phishtriage.parser import Hop
from phishtriage.urls import Link

from .conftest import attachment


def test_no_keys_means_no_lookups(make_mail):
    def fail(*_):
        raise AssertionError("must not call the network without API keys")

    assert enrich(make_mail(links=[Link("https://a.example", None, "text")]), fetch=fail, env={}) == []


def test_virustotal_and_abuseipdb(make_mail):
    calls = []

    def fake(url, headers):
        calls.append((url, headers))
        if "virustotal" in url:
            if "/files/" in url:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO())
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 60}}}}
        return {"data": {"abuseConfidenceScore": 92, "totalReports": 31, "isp": "Example Hosting"}}

    mail = make_mail(
        links=[Link("https://bad.example/x", None, "text")],
        attachments=[attachment("a.exe")],
        hops=[Hop("evil", "mx1", "203.0.113.45"), Hop("relay", "mx2", "10.0.0.5")],
    )
    results = enrich(mail, fetch=fake, env={"VT_API_KEY": "k1", "ABUSEIPDB_API_KEY": "k2"})
    by_source = {(r.source, r.indicator): r for r in results}

    assert by_source[("VirusTotal", "https://bad.example/x")].malicious == 7
    assert by_source[("VirusTotal", "ab" * 32)].detail == "not seen by VirusTotal"
    assert by_source[("AbuseIPDB", "203.0.113.45")].malicious == 92
    assert all(h.get("x-apikey") == "k1" for u, h in calls if "virustotal" in u)
    # The URL is looked up by its ID, never visited.
    assert not any(u.startswith("https://bad.example") for u, _ in calls)


def test_private_origin_ip_is_not_looked_up(make_mail):
    mail = make_mail(hops=[Hop("pc", "mx", "192.168.1.10")])
    assert enrich(mail, fetch=lambda *_: {}, env={"ABUSEIPDB_API_KEY": "k"}) == []
