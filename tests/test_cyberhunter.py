import json
from pathlib import Path
import tempfile
import unittest

from cyberhunter.cli import _extract_host, build_parser
from cyberhunter.modules.header_auditor import grade_headers
from cyberhunter.modules.port_scanner import COMMON_PORTS, parse_ports
from cyberhunter.modules.reporter import save_html_report, save_json_report


class TestCyberHunter(unittest.TestCase):
    def test_parse_ports_default(self):
        ports = parse_ports(None)
        self.assertEqual(ports, sorted(COMMON_PORTS.keys()))

    def test_parse_ports_custom_and_range(self):
        ports = parse_ports("443, 80, 8000-8002")
        self.assertEqual(ports, [80, 443, 8000, 8001, 8002])

    def test_parse_ports_invalid(self):
        with self.assertRaises(ValueError):
            parse_ports("99999")

    def test_grade_headers_perfect(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=()",
        }
        res = grade_headers(headers)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A+")
        self.assertEqual(len(res["missing"]), 0)

    def test_grade_headers_weak_csp_and_leak(self):
        headers = {
            "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
            "Server": "Apache/2.4.49",
        }
        res = grade_headers(headers)
        self.assertLess(res["score"], 25)
        self.assertEqual(res["grade"], "F")
        self.assertEqual(len(res["warnings"]), 2)

    def test_extract_host(self):
        self.assertEqual(_extract_host("https://example.com/login"), "example.com")
        self.assertEqual(_extract_host("example.com:8443/api"), "example.com")

    def test_cli_parser(self):
        parser = build_parser()
        args = parser.parse_args(["scan", "example.com", "--ports", "80,443", "--subdomains"])
        self.assertEqual(args.command, "scan")
        self.assertEqual(args.target, "example.com")
        self.assertTrue(args.subdomains)

    def test_report_export(self):
        sample = {"target": "example.com", "timestamp": "2026-01-01T00:00:00Z", "results": {"ok": True}}
        with tempfile.TemporaryDirectory() as tmp:
            jpath = Path(tmp) / "out.json"
            hpath = Path(tmp) / "out.html"
            save_json_report(sample, str(jpath))
            save_html_report(sample, str(hpath))
            self.assertTrue(json.loads(jpath.read_text())["results"]["ok"])
            self.assertIn("Ishant Hunter Security Report", hpath.read_text())


if __name__ == "__main__":
    unittest.main()


from cyberhunter.modules.path_recon import DEFAULT_PATHS
from cyberhunter.modules.tech_detector import fingerprint_response


class TestNewModules(unittest.TestCase):
    def test_fingerprint_response(self):
        headers = {"Server": "GitHub.com", "X-GitHub-Request-Id": "12345"}
        html = '<html><head><meta name="generator" content="Vite"></head><body><script type="module"></script></body></html>'
        techs = fingerprint_response(headers, html)
        names = {t["name"] for t in techs}
        self.assertIn("GitHub Pages", names)
        self.assertIn("Vite", names)

    def test_default_paths_includes_security_txt(self):
        self.assertIn(".well-known/security.txt", DEFAULT_PATHS)
        self.assertIn("robots.txt", DEFAULT_PATHS)

    def test_new_cli_subcommands(self):
        parser = build_parser()
        for cmd in ("rdap", "tech", "paths"):
            args = parser.parse_args([cmd, "example.com"])
            self.assertEqual(args.command, cmd)
