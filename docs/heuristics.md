# Heuristics and scoring

Every check adds points; the total (capped at 100) gives the verdict:

| Score | Verdict |
|---|---|
| 50 or more | 🔴 likely phishing |
| 25 to 49 | 🟠 suspicious |
| below 25 | 🟢 no strong indicators |

The weights are simple on purpose: an analyst must be able to see why a message got its verdict.
They are a starting point to tune with real reports from your own organization.

## Sender

| Check | Points | Why it matters |
|---|---|---|
| DMARC `fail` | 30 | The From domain's owner says this message is not theirs |
| SPF `fail` / `softfail` | 20 / 10 | The sending server is not authorized for that domain |
| DKIM `fail` | 15 | The signature is broken: the message was changed or forged |
| SPF/DKIM/DMARC `none` | 5 each | No protection: the domain can be spoofed easily |
| No authentication results at all | 5 | Nothing to verify; check the gateway logs |
| Reply-To on another domain | 20 | Replies go to the attacker, a classic in invoice and CEO fraud |
| Display name holds a different email address | 25 | `"billing@yourcompany.com" <x@evil.example>`: the reader sees the fake address |
| Return-Path on another domain | 5 | Weak signal: email service providers do this for legitimate bulk mail |

The tool reads the **top-most** `Authentication-Results` header, the one your own gateway added.
Headers further down can be forged by the sender.

## Links

| Check | Points | Example |
|---|---|---|
| Visible text shows one domain, link goes to another | 25 | text `https://www.bank.example/secure`, link `http://203.0.113.45/login.php` |
| Link to a raw IP address | 20 | `http://203.0.113.45/...` |
| Punycode (look-alike) domain | 20 | `xn--cntoso-bank-n7b.example` displays as a near copy of the real name |
| URL shortener | 10 | hides the real destination |

Links are only read from the message. The tool never visits them.

## Attachments

| Check | Points | Example |
|---|---|---|
| Executable, script or disk image | 35 | `.exe`, `.js`, `.hta`, `.lnk`, `.iso`, `.img`, `.one` |
| Macro-enabled Office file | 25 | `.docm`, `.xlsm` |
| HTML or SVG attachment | 25 | local fake login page, or HTML smuggling that builds a file in the browser |
| Archive | 10 | `.zip`, `.rar`, `.7z` can hide content from gateway scanners |
| Double extension | +15 | `Invoice.pdf.exe`, `Payment.pdf.html` |

Attachments are hashed (SHA-256) and never opened or executed.

## Content

| Check | Points | Example |
|---|---|---|
| Two or more urgency phrases | 10 | "within 24 hours", "account will be suspended", "último aviso" |
| Asks for credentials | 15 | "verify your account", "confirm your password", "confirme sua senha" |

Phrases are matched in English and Portuguese.

## Known limits

- Registrable domains use a short list of two-level suffixes (`com.br`, `co.uk`...) instead of the full Public
  Suffix List, to stay dependency-free.
- Content checks are keyword-based and easy to evade by rewording; they add context, they do not decide alone.
- A clean result does not prove a message is safe: new domains with valid SPF/DKIM/DMARC and no attachment
  score low. That is why the report always ends with an analyst decision.
