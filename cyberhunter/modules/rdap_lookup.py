"""WHOIS / RDAP Domain Registration Lookup."""

import json
from typing import Any, Dict, List
import urllib.parse
import urllib.request


def lookup_rdap(domain: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Query RDAP (Registration Data Access Protocol) for domain ownership and dates."""
    clean = domain.strip().lower()
    url = f"https://rdap.org/domain/{urllib.parse.quote(clean)}"
    req = urllib.request.Request(url, headers={"Accept": "application/rdap+json", "User-Agent": "CyberHunter/1.0"})

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
    except Exception as exc:
        return {"domain": clean, "error": f"RDAP lookup failed: {exc}"}

    events: Dict[str, str] = {}
    for ev in data.get("events", []):
        action = ev.get("eventAction")
        date = ev.get("eventDate")
        if action and date:
            events[action] = date

    registrar = "N/A"
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            vcard = ent.get("vcardArray", [])
            if len(vcard) > 1 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if len(item) >= 4 and item[0] == "fn":
                        registrar = str(item[3])
                        break

    nameservers: List[str] = [
        ns.get("ldhName", "").lower()
        for ns in data.get("nameservers", [])
        if ns.get("ldhName")
    ]

    return {
        "domain": data.get("ldhName", clean),
        "registrar": registrar,
        "status": data.get("status", []),
        "registered": events.get("registration", "N/A"),
        "expires": events.get("expiration", "N/A"),
        "last_changed": events.get("last changed", "N/A"),
        "nameservers": nameservers[:6],
    }
