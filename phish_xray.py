#!/usr/bin/env python3
"""PhishXray - phishing email / URL triage for SOC analysts (Cyberjay).

Offline, stdlib-only. Parses a raw email (headers + body) or a bare URL and
explains every indicator it finds: SPF/DKIM/DMARC results, envelope vs
visible-From mismatch, Reply-To divergence, display-name impersonation,
lookalike domains (edit distance vs domains you protect), URL tricks
(IP hosts, punycode, @-confusion, shorteners, risky TLDs), urgency
language and risky attachment names. It never fetches URLs or contacts
anyone - it is a triage aid, not a verdict machine.

Usage:
  python3 phish_xray.py --demo
  python3 phish_xray.py message.eml --protected example-bank.com
  python3 phish_xray.py --url https://example.com/login --json
  cat message.eml | python3 phish_xray.py -
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field, asdict
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlparse

RISKY_TLDS = {"xyz", "top", "click", "zip", "mov", "gq", "tk", "ml", "cf", "work", "live", "buzz"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "cutt.ly"}
URGENCY = ["immediate", "urgent", "verify now", "account suspended", "password expires",
           "action required", "within 24 hours", "unusual activity", "confirm your identity"]
BRAND_WORDS = ["paypal", "microsoft", "apple", "amazon", "google", "netflix", "bank",
               "security team", "support team", "helpdesk", "it department"]
RISKY_EXT = {".exe", ".scr", ".js", ".vbs", ".iso", ".img", ".html", ".htm", ".zip", ".rar", ".docm", ".xlsm"}
URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


@dataclass
class Finding:
    code: str
    points: int
    detail: str
    explanation: str


@dataclass
class Report:
    score: int = 0
    verdict: str = "LOW"
    findings: list = field(default_factory=list)
    urls: list = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    auth: dict = field(default_factory=dict)

    def add(self, code, points, detail, explanation):
        self.findings.append(Finding(code, points, detail, explanation))


def domain_of(addr: str) -> str:
    _, email = parseaddr(addr or "")
    return email.rsplit("@", 1)[-1].lower().strip(" >") if "@" in email else ""


def registrable(host: str) -> str:
    parts = (host or "").lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike(host: str, protected: list[str]) -> str | None:
    """Return the protected domain this host imitates, if any."""
    reg = registrable(host)
    for p in protected:
        p = p.lower()
        if reg == p:
            return None
        # brand name embedded in a different domain, e.g. paypal-secure.xyz
        brand = p.split(".")[0]
        if brand and brand in reg and reg != p:
            return p
        # token-level near miss: paypa1-secure.xyz -> token "paypa1" ~ "paypal"
        for token in re.split(r"[-_]", reg.split(".")[0]):
            if token and token != brand and levenshtein(token, brand) <= 1 and len(brand) >= 4:
                return p
        if 0 < levenshtein(reg, p) <= 2:
            return p
    return None


def analyse_url(url: str, protected: list[str], report: Report) -> None:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return
    if IP_RE.match(host):
        report.add("URL_IP_HOST", 20, url, "Link points to a raw IP address; legitimate services use named hosts.")
    if host.startswith("xn--") or ".xn--" in host:
        report.add("URL_PUNYCODE", 15, url, "Punycode host can render as a lookalike of a trusted brand (homograph).")
    if "@" in parsed.netloc:
        report.add("URL_AT_CONFUSION", 20, url, "Text before '@' is ignored by browsers - the real host follows it.")
    if registrable(host) in SHORTENERS:
        report.add("URL_SHORTENER", 10, url, "Shortened link hides the true destination from the reader.")
    tld = host.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        report.add("URL_RISKY_TLD", 10, url, f"'.{tld}' domains are cheap/disposable and over-represented in phishing.")
    if host.count("-") >= 3:
        report.add("URL_HYPHEN_HEAVY", 5, url, "Many hyphens often pad a brand name into an unrelated domain.")
    if parsed.scheme == "http":
        report.add("URL_PLAINTEXT_HTTP", 5, url, "Plain HTTP link - credentials entered there travel unencrypted.")
    hit = lookalike(host, protected)
    if hit:
        report.add("URL_LOOKALIKE", 30, f"{host} imitates {hit}",
                   "Domain is a near-miss / brand-embedding variant of a domain you protect.")


def parse_auth(value: str) -> dict:
    out = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=([a-z]+)", value or "", re.I)
        if m:
            out[mech] = m.group(1).lower()
    return out


def analyse_email(raw: bytes, protected: list[str]) -> Report:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    report = Report()
    for name in ("From", "Reply-To", "Return-Path", "Subject", "Date"):
        if msg[name]:
            report.headers[name] = str(msg[name])
    report.auth = parse_auth(str(msg["Authentication-Results"] or ""))
    for mech, pts in (("spf", 25), ("dkim", 15), ("dmarc", 25)):
        result = report.auth.get(mech)
        if result in ("fail", "softfail", "permerror"):
            report.add(f"AUTH_{mech.upper()}_FAIL", pts, f"{mech}={result}",
                       f"{mech.upper()} did not authenticate the sender - a core spoofing signal.")
        elif result is None:
            report.add(f"AUTH_{mech.upper()}_MISSING", 5, f"no {mech} result",
                       f"No {mech.upper()} result recorded; treat sender identity as unverified.")
    from_dom = domain_of(report.headers.get("From", ""))
    for hdr, code in (("Return-Path", "ENVELOPE_MISMATCH"), ("Reply-To", "REPLY_TO_DIVERGES")):
        other = domain_of(report.headers.get(hdr, ""))
        if from_dom and other and registrable(other) != registrable(from_dom):
            report.add(code, 20, f"From domain {from_dom} vs {hdr} domain {other}",
                       "Replies/bounces go somewhere other than the visible sender's domain.")
    display, _ = parseaddr(report.headers.get("From", ""))
    if display and from_dom:
        low = display.lower()
        for brand in BRAND_WORDS:
            if brand in low and brand.replace(" ", "") not in from_dom.replace("-", ""):
                report.add("DISPLAY_NAME_IMPERSONATION", 20,
                           f"Display name '{display}' but domain {from_dom}",
                           "Display name borrows a trusted brand the sending domain does not match.")
                break
    hit = lookalike(from_dom, protected) if from_dom else None
    if hit:
        report.add("SENDER_LOOKALIKE", 30, f"{from_dom} imitates {hit}",
                   "Sender domain is a near-miss of a domain you protect.")
    body_parts = []
    if msg.is_multipart():
        for part in msg.walk():
            fn = part.get_filename()
            if fn:
                ext = "." + fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
                if ext in RISKY_EXT:
                    report.add("RISKY_ATTACHMENT", 20, fn,
                               f"'{ext}' attachments are a common malware / credential-harvest carrier.")
            if part.get_content_type() == "text/plain":
                try:
                    body_parts.append(part.get_payload(decode=True).decode(errors="replace"))
                except Exception:
                    pass
    else:
        payload = msg.get_payload(decode=True)
        body_parts.append(payload.decode(errors="replace") if payload else str(msg.get_payload()))
    body = "\n".join(body_parts)
    subject = report.headers.get("Subject", "")
    text = (subject + "\n" + body).lower()
    hits = [w for w in URGENCY if w in text]
    if hits:
        report.add("URGENCY_LANGUAGE", min(5 * len(hits), 15), ", ".join(hits),
                   "Pressure language pushes the reader to act before checking.")
    report.urls = URL_RE.findall(body)
    for url in report.urls:
        analyse_url(url, protected, report)
    return finish(report)


def finish(report: Report) -> Report:
    report.score = min(100, sum(f.points for f in report.findings))
    report.verdict = ("CRITICAL" if report.score >= 65 else
                      "SUSPICIOUS" if report.score >= 35 else
                      "LOW" if report.score >= 10 else "MINIMAL")
    report.findings.sort(key=lambda f: -f.points)
    return report


DEMO_EMAIL = b"""From: PayPal Security Team <alert@paypa1-secure.xyz>
Reply-To: help@secure-bank-update.xyz
Return-Path: <bounce@c2-server.example>
To: analyst@example.com
Subject: URGENT: Account suspended - verify now within 24 hours
Authentication-Results: mx.example.com; spf=fail dkim=none dmarc=fail
Content-Type: text/plain; charset=utf-8

Unusual activity detected. Confirm your identity immediately:
http://185.220.101.4@paypa1-secure.xyz/login
Mirror: https://bit.ly/3xAmPle
"""


def render(report: Report) -> str:
    lines = [f"PhishXray verdict: {report.verdict}  (score {report.score}/100)"]
    if report.headers:
        lines.append("Headers: " + "; ".join(f"{k}={v}" for k, v in report.headers.items()))
    if report.auth:
        lines.append("Authentication: " + ", ".join(f"{k}={v}" for k, v in report.auth.items()))
    if report.urls:
        lines.append(f"URLs found: {len(report.urls)}")
        lines += [f"  - {u}" for u in report.urls]
    if report.findings:
        lines.append("Findings (highest first):")
        for f in report.findings:
            lines.append(f"  [+{f.points:>2}] {f.code}: {f.detail}")
            lines.append(f"        {f.explanation}")
    else:
        lines.append("No indicators found. Absence of indicators is not proof of safety.")
    lines.append("Next step: verify via a known channel; do not click links in the message.")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="PhishXray phishing email/URL triage (offline)")
    ap.add_argument("file", nargs="?", help=".eml file, or - for stdin")
    ap.add_argument("--url", help="analyse a single URL instead of an email")
    ap.add_argument("--protected", action="append", default=[],
                    help="domain you protect, for lookalike checks (repeatable)")
    ap.add_argument("--demo", action="store_true", help="run on the built-in synthetic sample")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)
    protected = args.protected or ["paypal.com", "example-bank.com"]
    if args.url:
        report = Report(urls=[args.url])
        analyse_url(args.url, protected, report)
        finish(report)
    elif args.demo:
        report = analyse_email(DEMO_EMAIL, protected)
    elif args.file == "-":
        report = analyse_email(sys.stdin.buffer.read(), protected)
    elif args.file:
        with open(args.file, "rb") as fh:
            report = analyse_email(fh.read(), protected)
    else:
        ap.print_help()
        return 2
    print(json.dumps(asdict(report), indent=2) if args.json else render(report))
    return 0 if report.score < 65 else 1


if __name__ == "__main__":
    raise SystemExit(main())
