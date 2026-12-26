# Ishant Hunter (CyberHunter)

**Ishant Hunter** is a fast, zero-dependency Python CLI security & reconnaissance scanner designed for **authorized security assessments, bug bounty recon, and defensive auditing**. Both `ishanthunter` and `cyberhunter` CLI commands are supported.

> **Disclaimer**: Use CyberHunter only on systems you own or have explicit written authorization to test.

## Documentation (Wiki)
- [Wiki Home](docs/Home.md)
- [Installation Guide (Linux & Windows)](docs/Installation.md)
- [Commands & Modules Reference](docs/Commands-and-Modules.md)
- [Security Grading & Reports](docs/Reports-and-Scoring.md)

## Features
- **Concurrent TCP Port Scanner (`ports`)**: Fast multi-threaded port scanning with banner grabbing and service detection.
- **SSL/TLS Auditor (`ssl`)**: Inspects TLS protocol version, cipher suite, certificate issuer, SANs, and expiration warnings.
- **HTTP Security Header Grader (`headers`)**: Audits `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, server banner leaks, and outputs an `A+` to `F` grade.
- **DNS & Email Security Recon (`dns`)**: Queries `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA` records via DoH and flags missing or weak `SPF` / `DMARC` policies.
- **Passive Subdomain Hunter (`subdomains`)**: Discovers subdomains via Certificate Transparency (`crt.sh`) and verifies live DNS resolution concurrently.
- **JSON & HTML Reports**: Export any scan with `--json report.json` or `--html report.html`.

## Installation & How to Run

### Linux / macOS / Kali / Termux
```bash
git clone https://github.com/parjapatuishant-lgtm/cyberhunter.git
cd cyberhunter

# Virtual environment setup (recommended on Ubuntu/Kali/Debian)
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# Run Ishant Hunter
cyberhunter --help
cyberhunter scan example.com
```
Or run directly without installing (inside the `cyberhunter` root folder):
```bash
python3 -m cyberhunter scan example.com
```

### Windows (PowerShell / CMD)
```powershell
git clone https://github.com/parjapatuishant-lgtm/cyberhunter.git
cd cyberhunter

# Virtual environment setup (PowerShell)
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e .

# Run Ishant Hunter
cyberhunter --help
cyberhunter scan example.com
```
*(In Windows CMD, activate with `.venv\Scripts\activate.bat` instead of `Activate.ps1`.)*

Or run directly without installing (inside the `cyberhunter` root folder):
```powershell
python -m cyberhunter scan example.com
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
