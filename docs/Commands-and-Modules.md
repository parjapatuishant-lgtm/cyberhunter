# Commands & Modules Reference

## 1. Full Scan (`scan`)
Runs DNS Recon, SSL/TLS Audit, HTTP Security Headers Audit, and TCP Port Scan in one command.
```bash
cyberhunter scan example.com
cyberhunter scan example.com --subdomains --html report.html --json report.json
```

## 2. TCP Port Scanner (`ports`)
Multi-threaded TCP connect scanner with service identification and banner grabbing.
```bash
cyberhunter ports scanme.nmap.org
cyberhunter ports scanme.nmap.org --ports 22,80,443,8000-8100 --threads 80 --timeout 1.0
```

## 3. SSL/TLS Auditor (`ssl`)
Inspects TLS protocol version, cipher suite, certificate issuer, SANs, and expiration countdown.
```bash
cyberhunter ssl example.com
cyberhunter ssl example.com --port 8443
```

## 4. HTTP Security Headers (`headers`)
Audits `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and detects server banner leaks.
```bash
cyberhunter headers https://example.com
```

## 5. DNS & Email Security Recon (`dns`)
Queries `A`, `AAAA`, `MX`, `NS`, `TXT`, and `CAA` records via DNS-over-HTTPS (Cloudflare DoH) and evaluates `SPF` and `DMARC` posture.
```bash
cyberhunter dns example.com
```

## 6. Passive Subdomain Hunter (`subdomains`)
Queries Certificate Transparency logs (`crt.sh`) and verifies live DNS resolution concurrently.
```bash
cyberhunter subdomains example.com --limit 50
cyberhunter subdomains example.com --no-resolve
```

## 7. WHOIS / RDAP Lookup (`rdap`)
Queries domain registration, registrar, expiration dates, and nameservers via RDAP.
```bash
cyberhunter rdap example.com
```

## 8. Technology Stack Detector (`tech`)
Fingerprints web servers, CDNs, hosting providers, CMS, and frontend frameworks.
```bash
cyberhunter tech https://example.com
```

## 9. Sensitive Path & Endpoint Recon (`paths`)
Probes common security/sensitive endpoints (`robots.txt`, `.well-known/security.txt`, `.git/HEAD`, `.env`, `swagger.json`, etc.).
```bash
cyberhunter paths https://example.com
```
