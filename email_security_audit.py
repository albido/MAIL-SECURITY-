#!/usr/bin/env python3
"""Passive DNS-based email-domain security posture checker.

Checks public DNS records only. It does not send email, authenticate to mailboxes,
probe SMTP services, or attempt account access.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any

try:
    import dns.resolver
    import dns.exception
except ImportError:
    print("Missing dependency: install with 'python -m pip install -r requirements.txt'", file=sys.stderr)
    raise SystemExit(2)


def query(name: str, rtype: str, timeout: float) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    try:
        answers = resolver.resolve(name, rtype, raise_on_no_answer=False)
        if answers.rrset is None:
            return []
        out = []
        for record in answers:
            if rtype == "TXT":
                out.append(b"".join(record.strings).decode("utf-8", "replace"))
            else:
                out.append(record.to_text().strip('"'))
        return out
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.resolver.LifetimeTimeout) as exc:
        return [f"ERROR: {type(exc).__name__}"]
    except Exception as exc:
        return [f"ERROR: {type(exc).__name__}: {exc}"]


def status(values: list[str], error_prefix: str = "ERROR:") -> str:
    if any(v.startswith(error_prefix) for v in values):
        return "ERROR"
    return "PRESENT" if values else "MISSING"


def audit(domain: str, selectors: list[str], timeout: float) -> dict[str, Any]:
    domain = domain.strip().rstrip(".").lower()
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+", domain):
        raise ValueError("Enter a valid fully-qualified domain name (for example, example.com).")

    mx = query(domain, "MX", timeout)
    txt = query(domain, "TXT", timeout)
    spf = [v for v in txt if v.lower().startswith("v=spf1")]
    dmarc = query(f"_dmarc.{domain}", "TXT", timeout)
    dmarc = [v for v in dmarc if v.lower().startswith("v=dmarc1")]
    dkim: dict[str, list[str]] = {}
    for selector in selectors:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", selector):
            continue
        records = query(f"{selector}._domainkey.{domain}", "TXT", timeout)
        dkim[selector] = [v for v in records if "v=dkim1" in v.lower() or "p=" in v.lower()]

    mta_sts = query(f"_mta-sts.{domain}", "TXT", timeout)
    tls_rpt = query(f"_smtp._tls.{domain}", "TXT", timeout)

    findings = []
    findings.append({
        "check": "MX records", "status": status(mx),
        "detail": mx or "No MX records found."
    })
    findings.append({
        "check": "SPF", "status": status(spf),
        "detail": spf or "No SPF TXT record found at the domain apex."
    })
    if len(spf) > 1:
        findings[-1]["status"] = "REVIEW"
        findings[-1]["recommendation"] = "Publish only one SPF policy record; multiple SPF records cause SPF permerror."
    elif spf and not spf[0].rstrip().endswith("-all") and not spf[0].rstrip().endswith("~all"):
        findings[-1]["status"] = "REVIEW"
        findings[-1]["recommendation"] = "Review the SPF ending mechanism; use a deliberate enforcement policy."
    findings.append({
        "check": "DMARC", "status": status(dmarc),
        "detail": dmarc or "No DMARC record found at _dmarc."
    })
    if dmarc and not any("p=reject" in v.lower() for v in dmarc):
        findings[-1]["status"] = "REVIEW"
        findings[-1]["recommendation"] = "Consider progressing from p=none/quarantine to p=reject after validating legitimate senders."
    findings.append({
        "check": "DKIM (candidate selectors)", "status": "PRESENT" if any(dkim.values()) else "NOT CONFIRMED",
        "detail": dkim,
        "note": "DKIM selectors are provider-specific. A missing candidate does not prove DKIM is absent; add your provider's selector."
    })
    findings.append({
        "check": "MTA-STS discovery", "status": status(mta_sts),
        "detail": mta_sts or "No _mta-sts TXT record found."
    })
    findings.append({
        "check": "TLS reporting (TLS-RPT)", "status": status(tls_rpt),
        "detail": tls_rpt or "No _smtp._tls TXT record found."
    })

    return {
        "domain": domain,
        "scope": "Passive public DNS configuration checks only",
        "findings": findings,
        "limitations": [
            "DKIM checks cover only the selectors supplied; selector discovery is not exhaustive.",
            "DNS presence does not prove that SPF, DKIM, DMARC, or transport policies are correctly aligned or enforced.",
            "This tool does not send messages or test mailbox credentials."
        ]
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit public DNS email-security records for a domain (authorized defensive use)."
    )
    parser.add_argument("domain", help="Domain to inspect, e.g. example.com")
    parser.add_argument("--selectors", nargs="*", default=[
        "default", "selector1", "selector2", "google", "k1", "mail", "dkim", "s1", "s2"
    ], help="DKIM selectors to check (provider-specific)")
    parser.add_argument("--timeout", type=float, default=3.0, help="DNS timeout in seconds (default: 3)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = parser.parse_args()
    if args.timeout <= 0 or args.timeout > 30:
        parser.error("--timeout must be greater than 0 and no more than 30 seconds")
    try:
        result = audit(args.domain, args.selectors, args.timeout)
    except ValueError as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Email security DNS audit: {result['domain']}")
        print("=" * 62)
        for item in result["findings"]:
            print(f"\n[{item['status']}] {item['check']}")
            detail = item["detail"]
            if isinstance(detail, list):
                for value in detail:
                    print(f"  - {value}")
            elif isinstance(detail, dict):
                for selector, records in detail.items():
                    print(f"  {selector}: {records or 'not found'}")
            else:
                print(f"  {detail}")
            if item.get("recommendation"):
                print(f"  Recommendation: {item['recommendation']}")
            if item.get("note"):
                print(f"  Note: {item['note']}")
        print("\nScope: passive public DNS checks; no email is sent and no accounts are accessed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
