"""HTTP Security Headers & Cookie Auditor."""

from typing import Any, Dict, List
import urllib.error
import urllib.request

SECURITY_HEADERS = {
    "strict-transport-security": {
        "name": "Strict-Transport-Security",
        "weight": 20,
        "recommendation": "Add HSTS (e.g., max-age=31536000; includeSubDomains; preload)",
    },
    "content-security-policy": {
        "name": "Content-Security-Policy",
        "weight": 25,
        "recommendation": "Define a strict CSP to mitigate XSS and data injection",
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "weight": 15,
        "recommendation": "Set X-Frame-Options to DENY or SAMEORIGIN to prevent clickjacking",
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "weight": 15,
        "recommendation": "Set X-Content-Type-Options: nosniff",
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "weight": 15,
        "recommendation": "Set Referrer-Policy (e.g., strict-origin-when-cross-origin)",
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "weight": 10,
        "recommendation": "Restrict browser features via Permissions-Policy",
    },
}


def grade_headers(headers: Dict[str, str]) -> Dict[str, Any]:
    """Evaluate a dictionary of HTTP response headers and compute a security grade."""
    lower = {k.lower(): v for k, v in headers.items()}
    score = 0
    present: Dict[str, str] = {}
    missing: List[Dict[str, str]] = []
    warnings: List[str] = []

    for key, meta in SECURITY_HEADERS.items():
        if key in lower:
            score += meta["weight"]
            present[meta["name"]] = lower[key]
            if key == "content-security-policy":
                csp_val = lower[key].lower()
                if "unsafe-inline" in csp_val or "unsafe-eval" in csp_val:
                    warnings.append("CSP contains 'unsafe-inline' or 'unsafe-eval', weakening XSS protection")
                    score = max(0, score - 8)
        else:
            missing.append({"header": meta["name"], "recommendation": meta["recommendation"]})

    for leak_header in ("server", "x-powered-by", "x-aspnet-version"):
        if leak_header in lower:
            warnings.append(f"Information disclosure via '{leak_header}': {lower[leak_header]}")

    if score >= 90:
        grade = "A+"
    elif score >= 80:
        grade = "A"
    elif score >= 65:
        grade = "B"
    elif score >= 50:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade,
        "present": present,
        "missing": missing,
        "warnings": warnings,
    }


def audit_headers(url: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Fetch HTTP headers for a target URL and audit security posture."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "CyberHunter/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_headers = dict(resp.headers.items())
            status_code = resp.status
            final_url = resp.geturl()
    except urllib.error.HTTPError as exc:
        raw_headers = dict(exc.headers.items()) if exc.headers else {}
        status_code = exc.code
        final_url = url
    except Exception as exc:
        return {"url": url, "error": str(exc)}

    evaluation = grade_headers(raw_headers)
    return {
        "url": final_url,
        "status_code": status_code,
        **evaluation,
    }
