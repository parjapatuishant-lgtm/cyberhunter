"""Authorized Security & Sensitive Endpoint Path Recon."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List
import urllib.error
import urllib.request

DEFAULT_PATHS = [
    "robots.txt",
    "sitemap.xml",
    ".well-known/security.txt",
    "security.txt",
    ".git/HEAD",
    ".env",
    "package.json",
    "swagger.json",
    "openapi.json",
    "api/health",
    "admin",
    "login",
]


def _check_path(base_url: str, path: str, timeout: float) -> Dict[str, Any]:
    target = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    req = urllib.request.Request(target, method="GET", headers={"User-Agent": "CyberHunter/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            size = len(resp.read(8192))
            return {"path": "/" + path.lstrip("/"), "url": target, "status": resp.status, "size": size, "found": True}
    except urllib.error.HTTPError as exc:
        interesting = exc.code in (401, 403)
        return {"path": "/" + path.lstrip("/"), "url": target, "status": exc.code, "size": 0, "found": interesting}
    except Exception:
        return {"path": "/" + path.lstrip("/"), "url": target, "status": 0, "size": 0, "found": False}


def scan_paths(url: str, paths: List[str] | None = None, timeout: float = 5.0, threads: int = 8) -> Dict[str, Any]:
    """Probe common security/sensitive endpoints on an authorized web target."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    targets = paths if paths is not None else DEFAULT_PATHS
    findings: List[Dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=min(threads, len(targets) or 1)) as pool:
        futs = [pool.submit(_check_path, url, p, timeout) for p in targets]
        for fut in as_completed(futs):
            res = fut.result()
            if res["found"]:
                findings.append(res)

    findings.sort(key=lambda x: (x["status"], x["path"]))
    return {
        "url": url,
        "checked_count": len(targets),
        "findings": findings,
    }
