# Phishing Triage

[![CI](https://github.com/piormorte/phishing-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/piormorte/phishing-triage/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-1F3A5F)
![dependencies](https://img.shields.io/badge/dependencies-none-2ea44f)

A command-line tool that does the first ten minutes of a SOC analyst's work on a **user-reported email**:
it reads the `.eml`, checks the sender, links and attachments, scores what it finds, and writes a
**ticket-ready report** with defanged IOCs and next steps.

Phishing is the most common alert in a SOC queue. Most reports need the same checks every time; this tool runs
them in under a second so the analyst can spend the time on the decision.

```bash
python -m phishtriage samples/phish_credential_harvest.eml
```

```text
# Phishing triage: 🔴 likely phishing (score 100/100)

| Points | Finding                                           | ATT&CK    | Evidence                                              |
|--------|---------------------------------------------------|-----------|-------------------------------------------------------|
| 30     | DMARC result: fail                                | T1684.002 | dmarc=fail in Authentication-Results                  |
| 25     | Link text shows one domain but points to another  | T1566.002 | text "hxxps://www[.]contoso-bank[.]example/secure"    |
|        |                                                   |           | goes to 203.0.113.45                                  |
| 20     | Replies go to a different domain than the sender  | T1566     | Reply-To: contoso.support.desk@freemail.example       |
| 20     | Link uses a punycode (look-alike) domain          | T1566.002 | xn--cntoso-bank-n7b.example                           |
...
```

Full example reports: [credential harvesting](examples/report_credential_harvest.md) ·
[malicious attachments](examples/report_invoice_attachment.md) · [legitimate newsletter](examples/report_legit_newsletter.md) ·
[JSON output](examples/report_invoice_attachment.json)

## 🔎 What it checks

| Area | Checks |
|---|---|
| **Sender** | SPF, DKIM and DMARC results from your gateway · Reply-To on another domain · display name that shows a fake address · Return-Path |
| **Links** | visible text vs real destination · raw IP addresses · punycode look-alike domains · URL shorteners |
| **Attachments** | executables, scripts and disk images (`.exe`, `.js`, `.hta`, `.lnk`, `.iso`) · macro documents · HTML/SVG (fake login pages, HTML smuggling) · archives · double extensions |
| **Content** | urgency and credential-request language, in English and Portuguese |
| **Delivery path** | `Received` hops in order, with the originating IP |

Every check, its weight and the reason behind it: [docs/heuristics.md](docs/heuristics.md).
Findings are mapped to **MITRE ATT&CK** (T1566.001/.002 phishing, T1684.002 email spoofing, T1036.007 double extension).

## 🛡️ Safe by design

- **Links are never visited** and **attachments are never opened**: attachments are only hashed (SHA-256).
- Every URL in the report is **defanged** (`hxxps://evil[.]example`), so it can be pasted into a ticket or chat.
- **No dependencies**: only the Python standard library. Nothing to audit beyond this repository.
- **Offline by default.** Reputation lookups only happen with `--enrich` and your own API keys.

## 🚀 Usage

```bash
git clone https://github.com/piormorte/phishing-triage && cd phishing-triage

python -m phishtriage message.eml                        # Markdown report on screen
python -m phishtriage message.eml -o report.md           # save it for the ticket
python -m phishtriage message.eml --json                 # JSON for a SOAR or SIEM pipeline
python -m phishtriage message.eml --fail-on suspicious   # exit code 2 for automation

# optional reputation lookups (read-only: nothing is uploaded)
export VT_API_KEY=...            # VirusTotal: link and attachment-hash reputation
export ABUSEIPDB_API_KEY=...     # AbuseIPDB: reputation of the originating IP
python -m phishtriage message.eml --enrich
```

To get a `.eml`: in Outlook, drag the message to a folder or use *Save as*; in Gmail, *Show original* →
*Download original*. Or install it as a command with `pip install .` and run `phishtriage message.eml`.

The JSON output has an `iocs` block (sender, URLs, domains, hashes, origin IPs) ready to feed a blocklist or a
SIEM lookup.

## 🧪 Tests

55 tests, all offline (API calls are mocked), on Python 3.10 and 3.13 in CI:

- each heuristic with a message that must trigger it and one that must not;
- the four [sample messages](samples/) end to end, with their expected verdicts;
- every report checked for live (non-defanged) URLs;
- enrichment: no network calls without keys, the URL is looked up by its ID and never visited,
  internal IPs are never sent to AbuseIPDB.

```bash
pip install pytest ruff
python -m pytest
ruff check . && ruff format --check .
```

The samples are synthetic: fictional organizations (Contoso, Northwind), reserved `.example` domains
(RFC 2606), documentation IP ranges (RFC 5737) and harmless placeholder "attachments". They are generated by
[`samples/make_samples.py`](samples/make_samples.py) and CI checks they are reproducible.

## 🗂️ Structure

```text
phishtriage/
  parser.py      .eml → headers, authentication results, Received hops, bodies, links, attachment hashes
  urls.py        link extraction, registrable domains, defanging (never fetches anything)
  heuristics.py  the checks, their points and the verdict
  enrich.py      optional VirusTotal / AbuseIPDB lookups
  report.py      Markdown and JSON reports with recommended actions
  cli.py         command line
samples/         synthetic phishing and legitimate messages
examples/        reports generated from the samples
docs/            heuristics and scoring
```

## ⚠️ Limits

The verdict is a triage aid, not a final answer. New domains with valid SPF/DKIM/DMARC and no attachment can score
low, and keyword checks can be evaded by rewording. The report always ends with the analyst's decision.

---

Author: **Yuri Martins** · [LinkedIn](https://www.linkedin.com/in/yuri-martins-581500431/) · [GitHub](https://github.com/piormorte)
