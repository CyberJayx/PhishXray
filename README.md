# PhishXray - phishing email & URL triage

By **Cyberjay**. Offline SOC triage for a raw email (`.eml`) or a bare URL. Every point of the score is explained: SPF/DKIM/DMARC results, envelope/Reply-To divergence, display-name impersonation, lookalike domains (edit-distance vs domains you protect), URL tricks (IP hosts, punycode, `@`-confusion, shorteners, risky TLDs), urgency language and risky attachment types. It never fetches a URL.

Stdlib-only Python 3.11+, fully offline, synthetic sample data only.
A single-file offline UI lives at `ui/index.html` - paste an email, get the same style of explained score in-browser. Nothing is uploaded.

## Quick start

```bash
python3 phish_xray.py --demo
python3 phish_xray.py message.eml --protected your-bank.com --protected yourbrand.com
python3 phish_xray.py --url https://example.com/login --json
cat message.eml | python3 phish_xray.py -
```

## Demo (real output)

```text
$ python3 phish_xray.py --demo
PhishXray verdict: CRITICAL  (score 100/100)
Headers: From=PayPal Security Team <alert@paypa1-secure.xyz>; Reply-To=help@secure-bank-update.xyz; Return-Path=<bounce@c2-server.example>; Subject=URGENT: Account suspended - verify now within 24 hours
Authentication: spf=fail, dkim=none, dmarc=fail
URLs found: 2
  - http://185.220.101.4@paypa1-secure.xyz/login
  - https://bit.ly/3xAmPle
Findings (highest first):
  [+30] SENDER_LOOKALIKE: paypa1-secure.xyz imitates paypal.com
        Sender domain is a near-miss of a domain you protect.
  [+30] URL_LOOKALIKE: paypa1-secure.xyz imitates paypal.com
        Domain is a near-miss / brand-embedding variant of a domain you protect.
  [+25] AUTH_SPF_FAIL: spf=fail
        SPF did not authenticate the sender - a core spoofing signal.
  [+25] AUTH_DMARC_FAIL: dmarc=fail
        DMARC did not authenticate the sender - a core spoofing signal.
  [+20] ENVELOPE_MISMATCH: From domain paypa1-secure.xyz vs Return-Path domain c2-server.example
        Replies/bounces go somewhere other than the visible sender's domain.
  [+20] REPLY_TO_DIVERGES: From domain paypa1-secure.xyz vs Reply-To domain secure-bank-update.xyz
        Replies/bounces go somewhere other than the visible sender's domain.
  [+20] DISPLAY_NAME_IMPERSONATION: Display name 'PayPal Security Team' but domain paypa1-secure.xyz
        Display name borrows a trusted brand the sending domain does not match.
  [+20] URL_AT_CONFUSION: http://185.220.101.4@paypa1-secure.xyz/login
        Text before '@' is ignored by browsers - the real host follows it.
  [+15] URGENCY_LANGUAGE: immediate, urgent, verify now, account suspended, within 24 hours, unusual activity, confirm your identity
        Pressure language pushes the reader to act before checking.
  [+10] URL_RISKY_TLD: http://185.220.101.4@paypa1-secure.xyz/login
        '.xyz' domains are cheap/disposable and over-represented in phishing.
  [+10] URL_SHORTENER: https://bit.ly/3xAmPle
        Shortened link hides the true destination from the reader.
  [+ 5] URL_PLAINTEXT_HTTP: http://185.220.101.4@paypa1-secure.xyz/login
        Plain HTTP link - credentials entered there travel unencrypted.
Next step: verify via a known channel; do not click links in the message.
```

## MITRE ATT&CK mapping

| Technique | Where it applies |
|---|---|
| Phishing (T1566) | Header/auth/URL indicators of a phishing message |
| Spearphishing Link (T1566.002) | URL analysis section |
| Spearphishing Attachment (T1566.001) | Risky-attachment check |

## Tests

```bash
pip install pytest
python -m pytest tests -q   # 12 tests
```

CI runs the suite on Python 3.11 and 3.12 (`.github/workflows/tests.yml`).

## Limitations

- Heuristic scoring, not a verdict: a clean score is not proof of safety, and legitimate bulk mail can trip indicators.
- Reads `Authentication-Results` as recorded by the receiving server; it does not re-verify DKIM signatures or query DNS.
- Lookalike detection needs `--protected` domains to compare against (defaults are illustrative).

## Roadmap

- DKIM signature re-verification and Received-chain hop analysis.
- Export findings as STIX 2.1 observables for TIP ingestion.
- Optional local blocklist file (no network lookups by default).

## Safety

Defensive use on systems/data you own or are authorised to analyse.
No network calls, no active scanning, no automated containment.
See `SECURITY.md`.
