"""Terminal ANSI, JSON, and HTML Report Generator for CyberHunter."""

import html
import json
from pathlib import Path
from typing import Any, Dict

CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def print_banner() -> None:
    print(
        f"""{CYAN}{BOLD}
   ______      __              __  __            __
  / ____/_  __/ /_  ___  _____/ / / /_  ______  / /____  _____
 / /   / / / / __ \\/ _ \\/ ___/ /_/ / / / / __ \\/ __/ _ \\/ ___/
/ /___/ /_/ / /_/ /  __/ /  / __  / /_/ / / / / /_/  __/ /
\\____/\\__, /_.___/\\___/_/  /_/ /_/\\__,_/_/ /_/\\__/\\___/_/
     /____/
{RESET}{YELLOW}{BOLD}  >>> ISHANT HUNTER — Authorized Security & Recon Scanner v1.0 <<<{RESET}
{DIM}[!] Use only on targets you own or have explicit written authorization to test.{RESET}\n"""
    )


def print_section(title: str) -> None:
    print(f"\n{CYAN}{BOLD}=== {title} ==={RESET}")


def print_ports_report(data: Dict[str, Any]) -> None:
    print_section(f"PORT SCAN: {data.get('target')} ({data.get('resolved_ip', 'N/A')})")
    if data.get("error"):
        print(f"{RED}Error: {data['error']}{RESET}")
        return
    open_ports = data.get("open_ports", [])
    print(f"Scanned {data.get('scanned_count', 0)} ports | Open: {GREEN}{len(open_ports)}{RESET}")
    for p in open_ports:
        banner = f" {DIM}({p['banner']}){RESET}" if p.get("banner") else ""
        print(f"  {GREEN}[OPEN]{RESET} {p['port']:<6} {p['service']:<12}{banner}")


def print_ssl_report(data: Dict[str, Any]) -> None:
    print_section(f"SSL/TLS AUDIT: {data.get('host')}:{data.get('port')}")
    if data.get("error"):
        print(f"{RED}Error: {data['error']}{RESET}")
        return
    print(f"  Protocol : {CYAN}{data.get('tls_version')}{RESET} | Cipher: {data.get('cipher')} ({data.get('cipher_bits')} bits)")
    print(f"  Subject  : {data.get('common_name')} | Issuer: {data.get('issuer')}")
    days = data.get("days_remaining")
    days_col = GREEN if (days is not None and days >= 30) else RED
    print(f"  Expires  : {data.get('valid_until')} ({days_col}{days} days left{RESET})")
    for f in data.get("findings", []):
        print(f"  {YELLOW}[!]{RESET} {f}")


def print_headers_report(data: Dict[str, Any]) -> None:
    print_section(f"HTTP SECURITY HEADERS: {data.get('url')}")
    if data.get("error"):
        print(f"{RED}Error: {data['error']}{RESET}")
        return
    grade = data.get("grade", "F")
    col = GREEN if grade.startswith("A") else (YELLOW if grade in ("B", "C") else RED)
    print(f"  Status: {data.get('status_code')} | Grade: {col}{BOLD}{grade}{RESET} ({data.get('score')}/100)")
    if data.get("present"):
        print(f"  {GREEN}Present:{RESET} {', '.join(data['present'].keys())}")
    for m in data.get("missing", []):
        print(f"  {RED}[MISSING]{RESET} {m['header']} -> {DIM}{m['recommendation']}{RESET}")
    for w in data.get("warnings", []):
        print(f"  {YELLOW}[WARN]{RESET} {w}")


def print_dns_report(data: Dict[str, Any]) -> None:
    print_section(f"DNS & EMAIL RECON: {data.get('domain')}")
    for rtype, vals in data.get("records", {}).items():
        if vals:
            print(f"  {CYAN}{rtype:<5}{RESET}: {', '.join(vals[:5])}")
    if data.get("dmarc"):
        print(f"  {CYAN}DMARC{RESET}: {data['dmarc'][0]}")
    for f in data.get("findings", []):
        print(f"  {YELLOW}[!]{RESET} {f}")


def print_subdomains_report(data: Dict[str, Any]) -> None:
    print_section(f"SUBDOMAIN HUNTER: {data.get('domain')}")
    if data.get("error"):
        print(f"{RED}Error: {data['error']}{RESET}")
        return
    subs = data.get("subdomains", [])
    live_count = sum(1 for s in subs if s.get("live"))
    print(f"  Discovered: {data.get('total_discovered', 0)} | Showing: {len(subs)} | Live: {GREEN}{live_count}{RESET}")
    for s in subs[:25]:
        tag = f"{GREEN}[LIVE]{RESET}" if s.get("live") else f"{DIM}[DEAD]{RESET}"
        print(f"  {tag} {s['subdomain']:<38} {DIM}{s['ip']}{RESET}")


def save_json_report(report: Dict[str, Any], path: str) -> None:
    Path(path).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\n{GREEN}[+] JSON report saved to {path}{RESET}")


def save_html_report(report: Dict[str, Any], path: str) -> None:
    target = html.escape(str(report.get("target", "Unknown")))
    ts = html.escape(str(report.get("timestamp", "")))
    pretty_json = html.escape(json.dumps(report, indent=2))
    content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Ishant Hunter Report — {target}</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 32px; }}
  .container {{ max-width: 960px; margin: 0 auto; }}
  h1 {{ color: #38bdf8; margin-bottom: 4px; }}
  .meta {{ color: #94a3b8; margin-bottom: 24px; font-size: 0.9rem; }}
  pre {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; overflow-x: auto; font-size: 0.85rem; line-height: 1.5; }}
</style>
</head>
<body>
  <div class="container">
    <h1>Ishant Hunter Security Report</h1>
    <div class="meta">Target: <strong>{target}</strong> &bull; Generated: {ts}</div>
    <pre>{pretty_json}</pre>
  </div>
</body>
</html>
"""
    Path(path).write_text(content, encoding="utf-8")
    print(f"{GREEN}[+] HTML report saved to {path}{RESET}")


def print_rdap_report(data: Dict[str, Any]) -> None:
    print_section(f"RDAP / WHOIS: {data.get('domain')}")
    if data.get("error"):
        print(f"{RED}Error: {data['error']}{RESET}")
        return
    print(f"  Registrar  : {CYAN}{data.get('registrar')}{RESET}")
    print(f"  Registered : {data.get('registered')} | Expires: {data.get('expires')}")
    if data.get("status"):
        print(f"  Status     : {', '.join(data['status'][:4])}")
    if data.get("nameservers"):
        print(f"  Nameservers: {', '.join(data['nameservers'])}")


def print_tech_report(data: Dict[str, Any]) -> None:
    print_section(f"TECH STACK: {data.get('url')}")
    if data.get("error"):
        print(f"{RED}Error: {data['error']}{RESET}")
        return
    techs = data.get("technologies", [])
    if not techs:
        print(f"  {DIM}No specific technologies fingerprinted.{RESET}")
        return
    for t in techs:
        print(f"  {GREEN}[FOUND]{RESET} {t['name']:<22} {CYAN}({t['category']}){RESET} {DIM}- {t['evidence']}{RESET}")


def print_paths_report(data: Dict[str, Any]) -> None:
    print_section(f"PATH RECON: {data.get('url')}")
    findings = data.get("findings", [])
    print(f"  Checked {data.get('checked_count', 0)} endpoints | Interesting/Found: {GREEN}{len(findings)}{RESET}")
    for f in findings:
        col = GREEN if f["status"] == 200 else YELLOW
        print(f"  {col}[{f['status']}]{RESET} {f['path']:<26} {DIM}({f['size']} bytes){RESET}")
