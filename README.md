# Ishant Hunter (CyberHunter)

**Ishant Hunter** is a fast, zero-dependency Python CLI security & reconnaissance scanner designed for **authorized security assessments, bug bounty recon, and defensive auditing**. Both `ishanthunter` and `cyberhunter` CLI commands are supported.

> **Disclaimer**: Use CyberHunter only on systems you own or have explicit written authorization to test.

## Features
- **Concurrent TCP Port Scanner (`ports`)**: Fast multi-threaded port scanning with banner grabbing and service detection.
- **SSL/TLS Auditor (`ssl`)**: Inspects TLS protocol version, cipher suite, certificate issuer, SANs, and expiration warnings.
- **HTTP Security Header Grader (`headers`)**: Audits `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, server banner leaks, and outputs an `A+` to `F` grade.
- **DNS & Email Security Recon (`dns`)**: Queries `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA` records via DoH and flags missing or weak `SPF` / `DMARC` policies.
- **Passive Subdomain Hunter (`subdomains`)**: Discovers subdomains via Certificate Transparency (`crt.sh`) and verifies live DNS resolution concurrently.
- **JSON & HTML Reports**: Export any scan with `--json report.json` or `--html report.html`.

## Installation
```bash
git clone https://github.com/parjapatuishant-lgtm/cyberhunter.git
cd cyberhunter
pip install -e .
```
Or run directly without installing:
```bash
python3 -m cyberhunter --help
```

## Usage Examples
```bash
# Full authorized recon & audit
cyberhunter scan example.com --html report.html --json report.json

# Full scan including passive subdomain discovery
cyberhunter scan example.com --subdomains

# Custom port range scan
cyberhunter ports scanme.nmap.org --ports 22,80,443,8000-8100

# Audit HTTP security headers
cyberhunter headers https://example.com

# Audit SSL/TLS certificate
cyberhunter ssl example.com

# Check DNS & SPF/DMARC email posture
cyberhunter dns example.com
```
