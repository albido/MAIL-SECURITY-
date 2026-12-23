# Email Security Auditor

A Python command-line tool for reviewing a domain's **public DNS email-security posture**. It checks MX, SPF, DMARC, candidate DKIM selectors, MTA-STS discovery, and TLS-RPT.

This is a defensive configuration-audit tool. It does not break into email accounts, guess passwords, send messages, exploit mail servers, or access private mailboxes.

## Requirements

- Python 3.9+
- Internet access to query public DNS
- The dependency in `requirements.txt`

## Installation

### Linux / macOS
```bash
git clone https://github.com/albido/MAIL-SECURITY-.git
cd MAIL-SECURITY-
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Windows PowerShell
```powershell
git clone https://github.com/albido/MAIL-SECURITY-.git
cd MAIL-SECURITY-
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
```

## Usage

Basic audit:
```bash
python email_security_audit.py example.com
```

JSON output:
```bash
python email_security_audit.py example.com --json
```

Specify DKIM selectors used by your mail provider:
```bash
python email_security_audit.py example.com --selectors selector1 selector2 google
```

Adjust DNS timeout:
```bash
python email_security_audit.py example.com --timeout 5
```

## What the checks mean

| Check | Purpose |
|---|---|
| MX | Finds the domain's inbound mail exchangers |
| SPF | Finds the domain-apex SPF TXT policy and flags multiple records |
| DMARC | Checks the `_dmarc` TXT policy and highlights non-reject enforcement |
| DKIM | Checks candidate selectors supplied on the command line |
| MTA-STS | Checks for the `_mta-sts` discovery TXT record |
| TLS-RPT | Checks for the `_smtp._tls` reporting TXT record |

## Important limitations

- DKIM selectors are provider-specific. The default list is only a set of common candidates; it is not exhaustive. Supply the selector documented by your provider.
- A DNS record being present does not prove that mail authentication passes or that identifiers align.
- The tool does not validate the contents of an MTA-STS HTTPS policy, test SMTP TLS negotiation, or send test messages.
- Run audits only for domains you own or are authorized to assess.

## Responsible use

Use the results to improve legitimate mail-domain configuration. Do not use this project to access accounts or systems without authorization.
