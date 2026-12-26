"""Passive Subdomain Hunter using Certificate Transparency (crt.sh) + Live Resolution."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import socket
from typing import Any, Dict, List
import urllib.parse
import urllib.request


def _resolve_host(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ""


def hunt_subdomains(domain: str, resolve: bool = True, limit: int = 100, timeout: float = 12.0) -> Dict[str, Any]:
    """Enumerate subdomains passively from crt.sh and optionally verify live DNS resolution."""
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "CyberHunter/1.0"})

    found_names = set()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            entries = json.loads(resp.read().decode("utf-8", errors="ignore"))
        for entry in entries:
            for name in entry.get("name_value", "").splitlines():
                clean = name.strip().lower().lstrip("*.")
                if clean.endswith(domain.lower()) and " " not in clean:
                    found_names.add(clean)
    except Exception as exc:
        return {"domain": domain, "error": f"crt.sh query failed: {exc}", "subdomains": []}

    sorted_names = sorted(found_names)[:limit]
    results: List[Dict[str, str]] = []

    if resolve and sorted_names:
        with ThreadPoolExecutor(max_workers=20) as pool:
            futs = {pool.submit(_resolve_host, sub): sub for sub in sorted_names}
            for fut in as_completed(futs):
                sub = futs[fut]
                ip = fut.result()
                results.append({"subdomain": sub, "ip": ip or "unresolved", "live": bool(ip)})
        results.sort(key=lambda x: (not x["live"], x["subdomain"]))
    else:
        results = [{"subdomain": s, "ip": "not-checked", "live": False} for s in sorted_names]

    return {
        "domain": domain,
        "total_discovered": len(found_names),
        "returned": len(results),
        "subdomains": results,
    }
