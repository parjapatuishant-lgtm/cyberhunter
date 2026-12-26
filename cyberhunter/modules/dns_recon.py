"""DNS & Email Security Posture Recon (via DoH + socket)."""

import json
import socket
from typing import Any, Dict, List
import urllib.parse
import urllib.request


def _doh_query(domain: str, rtype: str, timeout: float = 5.0) -> List[str]:
    """Query Cloudflare DNS-over-HTTPS JSON API for a given record type."""
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type={rtype}"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "CyberHunter/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return [ans["data"].strip('"') for ans in data.get("Answer", []) if "data" in ans]
    except Exception:
        return []


def recon_dns(domain: str) -> Dict[str, Any]:
    """Gather DNS records and evaluate SPF/DMARC email security posture."""
    records: Dict[str, List[str]] = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
        vals = _doh_query(domain, rtype)
        if not vals and rtype == "A":
            try:
                vals = list({info[4][0] for info in socket.getaddrinfo(domain, None, socket.AF_INET)})
            except Exception:
                vals = []
        records[rtype] = vals

    dmarc_records = _doh_query(f"_dmarc.{domain}", "TXT")
    txt_all = records.get("TXT", [])
    spf_records = [t for t in txt_all if t.lower().startswith("v=spf1")]

    findings: List[str] = []
    if not spf_records:
        findings.append("MEDIUM: Missing SPF record (domain may be vulnerable to email spoofing)")
    elif any("+all" in s for s in spf_records):
        findings.append("HIGH: SPF uses '+all' (allows any server to send mail on behalf of domain)")

    if not dmarc_records:
        findings.append("MEDIUM: Missing DMARC record at _dmarc." + domain)
    elif any("p=none" in d.lower() for d in dmarc_records):
        findings.append("LOW: DMARC policy is set to 'p=none' (monitoring only, no enforcement)")

    if not records.get("CAA"):
        findings.append("INFO: No CAA record found restricting which CAs can issue certificates")

    return {
        "domain": domain,
        "records": records,
        "spf": spf_records,
        "dmarc": dmarc_records,
        "findings": findings,
    }
