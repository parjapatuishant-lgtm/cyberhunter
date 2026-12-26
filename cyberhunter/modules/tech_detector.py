"""Web Technology Stack & Server Fingerprinter."""

import re
from typing import Any, Dict, List
import urllib.error
import urllib.request


def fingerprint_response(headers: Dict[str, str], html_body: str) -> List[Dict[str, str]]:
    """Identify servers, CDNs, frameworks, and libraries from HTTP headers and HTML."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    detected: List[Dict[str, str]] = []
    seen = set()

    def add(name: str, category: str, evidence: str) -> None:
        if name not in seen:
            seen.add(name)
            detected.append({"name": name, "category": category, "evidence": evidence})

    server = lower_headers.get("server", "")
    if server:
        add(server, "Web Server / Edge", f"Server: {server}")

    powered = lower_headers.get("x-powered-by", "")
    if powered:
        add(powered, "Backend / Runtime", f"X-Powered-By: {powered}")

    if "cf-ray" in lower_headers or "cloudflare" in server.lower():
        add("Cloudflare", "CDN / WAF", "CF-Ray / Server header")
    if "x-github-request-id" in lower_headers or "github.com" in server.lower():
        add("GitHub Pages", "Hosting", "X-GitHub-Request-Id / Server")
    if "x-vercel-id" in lower_headers:
        add("Vercel", "Hosting", "X-Vercel-Id header")
    if "x-nf-request-id" in lower_headers:
        add("Netlify", "Hosting", "X-Nf-Request-Id header")

    gen_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html_body, re.I)
    if gen_match:
        add(gen_match.group(1), "CMS / Generator", "<meta name='generator'>")

    body_lower = html_body.lower()
    markers = [
        ("Next.js", "Framework", ["__next_data__", "/_next/static"]),
        ("React", "Frontend Library", ["data-reactroot", "__react"]),
        ("Vue.js", "Frontend Framework", ["data-v-", "__vue__"]),
        ("Vite", "Build Tool", ["/@vite/client", "type=\"module\""]),
        ("WordPress", "CMS", ["wp-content/", "wp-includes/"]),
        ("Tailwind CSS", "CSS Framework", ["tailwindcss", "--tw-"]),
        ("Bootstrap", "CSS Framework", ["bootstrap.min.css", "bootstrap.bundle"]),
        ("Three.js", "3D / WebGL", ["three.js", "three.module"]),
    ]
    for name, cat, pats in markers:
        for pat in pats:
            if pat in body_lower:
                add(name, cat, f"HTML marker: {pat}")
                break

    return detected


def detect_tech(url: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Fetch a URL and fingerprint its technology stack."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    req = urllib.request.Request(url, headers={"User-Agent": "CyberHunter/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = dict(resp.headers.items())
            body = resp.read(150_000).decode("utf-8", errors="ignore")
            final_url = resp.geturl()
            status = resp.status
    except urllib.error.HTTPError as exc:
        headers = dict(exc.headers.items()) if exc.headers else {}
        body = ""
        final_url = url
        status = exc.code
    except Exception as exc:
        return {"url": url, "error": str(exc), "technologies": []}

    techs = fingerprint_response(headers, body)
    return {
        "url": final_url,
        "status_code": status,
        "technologies": techs,
    }
