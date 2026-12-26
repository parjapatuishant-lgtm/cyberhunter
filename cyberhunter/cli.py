"""Command-line interface for CyberHunter."""

import argparse
from datetime import datetime, timezone
import sys
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from .modules.dns_recon import recon_dns
from .modules.header_auditor import audit_headers
from .modules.path_recon import scan_paths
from .modules.port_scanner import parse_ports, scan_ports
from .modules.rdap_lookup import lookup_rdap
from .modules.reporter import (
    print_banner,
    print_dns_report,
    print_headers_report,
    print_paths_report,
    print_ports_report,
    print_rdap_report,
    print_ssl_report,
    print_subdomains_report,
    print_tech_report,
    save_html_report,
    save_json_report,
)
from .modules.ssl_auditor import audit_ssl
from .modules.subdomain_hunter import hunt_subdomains
from .modules.tech_detector import detect_tech


def _extract_host(target: str) -> str:
    if target.startswith(("http://", "https://")):
        return urlparse(target).hostname or target
    return target.split("/")[0].split(":")[0]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyberhunter",
        description="Ishant Hunter — Authorized CLI Security & Recon Scanner",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_export_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument("--json", dest="json_out", help="Export scan results to a JSON file")
        p.add_argument("--html", dest="html_out", help="Export scan results to an HTML report")
        p.add_argument("--quiet", action="store_true", help="Suppress ASCII banner")

    # Full scan
    p_scan = subparsers.add_parser("scan", help="Run full authorized recon & audit (DNS, SSL, Headers, Tech, Ports)")
    p_scan.add_argument("target", help="Target domain, IP, or URL")
    p_scan.add_argument("--ports", help="Port spec (e.g. 22,80,443,8000-8080)")
    p_scan.add_argument("--subdomains", action="store_true", help="Also run passive subdomain enumeration (crt.sh)")
    p_scan.add_argument("--paths", action="store_true", help="Also probe common security/sensitive endpoints")
    p_scan.add_argument("--rdap", action="store_true", help="Also run RDAP/WHOIS domain lookup")
    add_export_flags(p_scan)

    # Ports
    p_ports = subparsers.add_parser("ports", help="Concurrent TCP port scan with banner grabbing")
    p_ports.add_argument("target", help="Target hostname or IP")
    p_ports.add_argument("--ports", help="Port spec (e.g. 22,80,443,8000-8080)")
    p_ports.add_argument("--timeout", type=float, default=1.2, help="Socket timeout in seconds (default: 1.2)")
    p_ports.add_argument("--threads", type=int, default=50, help="Concurrent worker threads (default: 50)")
    add_export_flags(p_ports)

    # SSL
    p_ssl = subparsers.add_parser("ssl", help="Audit SSL/TLS certificate & cipher suite")
    p_ssl.add_argument("target", help="Target hostname")
    p_ssl.add_argument("--port", type=int, default=443, help="TLS port (default: 443)")
    add_export_flags(p_ssl)

    # Headers
    p_headers = subparsers.add_parser("headers", help="Audit HTTP security headers and compute A-F grade")
    p_headers.add_argument("target", help="Target URL or domain")
    add_export_flags(p_headers)

    # DNS
    p_dns = subparsers.add_parser("dns", help="DNS records & SPF/DMARC email security recon")
    p_dns.add_argument("target", help="Target domain")
    add_export_flags(p_dns)

    # Subdomains
    p_sub = subparsers.add_parser("subdomains", help="Passive subdomain discovery via Certificate Transparency")
    p_sub.add_argument("target", help="Target root domain")
    p_sub.add_argument("--limit", type=int, default=100, help="Max subdomains to return (default: 100)")
    p_sub.add_argument("--no-resolve", action="store_true", help="Skip live DNS resolution check")
    add_export_flags(p_sub)

    # RDAP / WHOIS
    p_rdap = subparsers.add_parser("rdap", help="WHOIS / RDAP domain registration lookup")
    p_rdap.add_argument("target", help="Target root domain")
    add_export_flags(p_rdap)

    # Tech Detector
    p_tech = subparsers.add_parser("tech", help="Fingerprint web server, CDN, and frontend stack")
    p_tech.add_argument("target", help="Target URL or domain")
    add_export_flags(p_tech)

    # Path Recon
    p_paths = subparsers.add_parser("paths", help="Probe common security and sensitive web endpoints")
    p_paths.add_argument("target", help="Target base URL or domain")
    add_export_flags(p_paths)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not getattr(args, "quiet", False):
        print_banner()

    host = _extract_host(args.target)
    report: Dict[str, Any] = {
        "target": args.target,
        "host": host,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "results": {},
    }

    if args.command == "ports":
        ports = parse_ports(args.ports)
        res = scan_ports(host, ports=ports, timeout=args.timeout, threads=args.threads)
        report["results"]["ports"] = res
        print_ports_report(res)

    elif args.command == "ssl":
        res = audit_ssl(host, port=args.port)
        report["results"]["ssl"] = res
        print_ssl_report(res)

    elif args.command == "headers":
        res = audit_headers(args.target)
        report["results"]["headers"] = res
        print_headers_report(res)

    elif args.command == "dns":
        res = recon_dns(host)
        report["results"]["dns"] = res
        print_dns_report(res)

    elif args.command == "subdomains":
        res = hunt_subdomains(host, resolve=not args.no_resolve, limit=args.limit)
        report["results"]["subdomains"] = res
        print_subdomains_report(res)

    elif args.command == "rdap":
        res = lookup_rdap(host)
        report["results"]["rdap"] = res
        print_rdap_report(res)

    elif args.command == "tech":
        res = detect_tech(args.target)
        report["results"]["tech"] = res
        print_tech_report(res)

    elif args.command == "paths":
        res = scan_paths(args.target)
        report["results"]["paths"] = res
        print_paths_report(res)

    elif args.command == "scan":
        dns_res = recon_dns(host)
        report["results"]["dns"] = dns_res
        print_dns_report(dns_res)

        ssl_res = audit_ssl(host)
        report["results"]["ssl"] = ssl_res
        print_ssl_report(ssl_res)

        hdr_res = audit_headers(args.target)
        report["results"]["headers"] = hdr_res
        print_headers_report(hdr_res)

        tech_res = detect_tech(args.target)
        report["results"]["tech"] = tech_res
        print_tech_report(tech_res)

        ports = parse_ports(args.ports)
        port_res = scan_ports(host, ports=ports)
        report["results"]["ports"] = port_res
        print_ports_report(port_res)

        if args.rdap:
            rdap_res = lookup_rdap(host)
            report["results"]["rdap"] = rdap_res
            print_rdap_report(rdap_res)

        if args.paths:
            path_res = scan_paths(args.target)
            report["results"]["paths"] = path_res
            print_paths_report(path_res)

        if args.subdomains:
            sub_res = hunt_subdomains(host)
            report["results"]["subdomains"] = sub_res
            print_subdomains_report(sub_res)

    if getattr(args, "json_out", None):
        save_json_report(report, args.json_out)
    if getattr(args, "html_out", None):
        save_html_report(report, args.html_out)

    return 0


if __name__ == "__main__":
    sys.exit(main())
