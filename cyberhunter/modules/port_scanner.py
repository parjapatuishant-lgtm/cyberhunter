"""Concurrent TCP Port Scanner with Banner Grabbing."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
from typing import Dict, List, Optional

COMMON_PORTS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPCbind",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}


def parse_ports(port_spec: Optional[str]) -> List[int]:
    """Parse a port specification like '80,443,8000-8010' or None for common ports."""
    if not port_spec:
        return sorted(COMMON_PORTS.keys())

    ports = set()
    for part in port_spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            p = int(part)
            if p < 1 or p > 65535:
                raise ValueError(f"Invalid port number: {p}")
            ports.add(p)
    return sorted(ports)


def _probe_port(host: str, port: int, timeout: float) -> Optional[dict]:
    """Attempt TCP connect and lightweight banner grab on a single port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if sock.connect_ex((host, port)) != 0:
            return None

        banner = ""
        try:
            if port in (80, 8000, 8080):
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
            data = sock.recv(512)
            banner = data.decode("utf-8", errors="ignore").strip().splitlines()[0][:100] if data else ""
        except Exception:
            banner = ""

        return {
            "port": port,
            "state": "open",
            "service": COMMON_PORTS.get(port, "unknown"),
            "banner": banner,
        }
    except Exception:
        return None
    finally:
        sock.close()


def scan_ports(
    target: str,
    ports: Optional[List[int]] = None,
    timeout: float = 1.2,
    threads: int = 50,
) -> dict:
    """Scan target host for open TCP ports."""
    port_list = ports if ports is not None else sorted(COMMON_PORTS.keys())
    try:
        resolved_ip = socket.gethostbyname(target)
    except socket.gaierror as exc:
        return {"target": target, "error": f"DNS resolution failed: {exc}", "open_ports": []}

    open_ports: List[dict] = []
    with ThreadPoolExecutor(max_workers=min(threads, len(port_list) or 1)) as pool:
        futures = {pool.submit(_probe_port, resolved_ip, p, timeout): p for p in port_list}
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                open_ports.append(res)

    open_ports.sort(key=lambda x: x["port"])
    return {
        "target": target,
        "resolved_ip": resolved_ip,
        "scanned_count": len(port_list),
        "open_ports": open_ports,
    }
