from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from email.parser import Parser
from http.client import HTTPConnection, HTTPSConnection
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _as_ip_or_none(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def probe_dns_resolution(domain: str, timeout: float = 6.0) -> Dict[str, Any]:
    del timeout  # getaddrinfo has no per-call timeout parameter in stdlib
    records: List[Dict[str, str]] = []
    seen = set()

    infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        ip = sockaddr[0]
        key = (family, ip)
        if key in seen:
            continue
        seen.add(key)
        records.append(
            {
                "family": "IPv6" if family == socket.AF_INET6 else "IPv4",
                "ip": ip,
            }
        )

    return {
        "kind": "dns",
        "target": {"type": "domain", "value": domain},
        "status": "ok",
        "resolved_count": len(records),
        "records": records,
        "checked_at": utc_now_iso(),
    }


def probe_ptr(ip: str, timeout: float = 6.0) -> Dict[str, Any]:
    del timeout  # gethostbyaddr has no per-call timeout parameter in stdlib
    ipaddress.ip_address(ip)
    host, aliases, addresses = socket.gethostbyaddr(ip)

    return {
        "kind": "ptr",
        "target": {"type": "ip", "value": ip},
        "status": "ok",
        "hostname": host,
        "aliases": aliases,
        "addresses": addresses,
        "checked_at": utc_now_iso(),
    }


def _extract_title(html: str) -> Optional[str]:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, flags=re.IGNORECASE | re.DOTALL)
    if not m:
        return None
    return re.sub(r"\s+", " ", m.group(1)).strip()[:512] or None


def probe_http_endpoint(
    host: str,
    *,
    port: Optional[int] = None,
    path: str = "/",
    https: bool = False,
    host_header: Optional[str] = None,
    timeout: float = 8.0,
) -> Dict[str, Any]:
    conn_cls = HTTPSConnection if https else HTTPConnection
    used_port = port or (443 if https else 80)
    conn = conn_cls(host, used_port, timeout=timeout)

    request_headers = {}
    if host_header:
        request_headers["Host"] = host_header

    try:
        conn.request("GET", path, headers=request_headers)
        resp = conn.getresponse()
        body_bytes = resp.read(8192)
        body = body_bytes.decode("utf-8", errors="replace")
        title = _extract_title(body)
        headers = {k.lower(): v for k, v in resp.getheaders()}
        server = headers.get("server")

        target_type = "ip" if _as_ip_or_none(host) else "domain"

        return {
            "kind": "http",
            "target": {"type": target_type, "value": host},
            "status": "ok",
            "scheme": "https" if https else "http",
            "port": used_port,
            "path": path,
            "http_status": resp.status,
            "reason": resp.reason,
            "server_header": server,
            "title": title,
            "response_headers": headers,
            "checked_at": utc_now_iso(),
        }
    finally:
        conn.close()


def _read_until_header_end(sock: socket.socket, limit: int = 65536) -> bytes:
    chunks = []
    total = 0
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        data = b"".join(chunks)
        if b"\r\n\r\n" in data:
            return data
        if total > limit:
            raise RuntimeError("proxy response headers too large")
    return b"".join(chunks)


def _parse_status_line(header_blob: str) -> Tuple[int, str]:
    first = header_blob.splitlines()[0] if header_blob.splitlines() else ""
    parts = first.split(" ", 2)
    if len(parts) < 2:
        raise RuntimeError(f"invalid proxy response line: {first!r}")
    code = int(parts[1])
    reason = parts[2] if len(parts) > 2 else ""
    return code, reason


def _cert_summary(cert: Dict[str, Any]) -> Dict[str, Any]:
    cn = None
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                cn = value
                break
    san_dns = []
    for item in cert.get("subjectAltName", ()):
        if len(item) == 2 and item[0] == "DNS":
            san_dns.append(item[1])

    return {
        "subject_cn": cn,
        "san_dns": sorted(set(san_dns)),
        "issuer": cert.get("issuer"),
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
    }


def _proxy_exit_ip_via_http(
    proxy_host: str,
    proxy_port: int,
    timeout: float,
    url: str = "http://api.ipify.org/",
) -> Optional[str]:
    parsed = urlparse(url)
    if parsed.scheme != "http":
        return None

    with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as sock:
        request = (
            f"GET {url} HTTP/1.1\r\n"
            f"Host: {parsed.netloc}\r\n"
            "Connection: close\r\n"
            "User-Agent: proxy-asset-manager/0.4\r\n"
            "\r\n"
        )
        sock.sendall(request.encode("utf-8"))
        raw = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            raw += chunk

    text = raw.decode("utf-8", errors="replace")
    parts = text.split("\r\n\r\n", 1)
    if len(parts) != 2:
        return None
    body = parts[1].strip().splitlines()[0].strip()
    return _as_ip_or_none(body)


def probe_https_proxy(
    proxy_host: str,
    proxy_port: int,
    *,
    target_host: str,
    target_port: int = 443,
    timeout: float = 10.0,
    check_exit_ip: bool = True,
    exit_ip_url: str = "http://api.ipify.org/",
) -> Dict[str, Any]:
    connect_response_headers: Dict[str, str] = {}

    with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as sock:
        connect_request = (
            f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
            f"Host: {target_host}:{target_port}\r\n"
            "Proxy-Connection: Keep-Alive\r\n"
            "User-Agent: proxy-asset-manager/0.4\r\n"
            "\r\n"
        )
        sock.sendall(connect_request.encode("utf-8"))

        header_blob = _read_until_header_end(sock).decode("iso-8859-1", errors="replace")
        status_code, reason = _parse_status_line(header_blob)

        header_text = header_blob.split("\r\n\r\n", 1)[0]
        lines = header_text.split("\r\n")
        parser = Parser()
        headers = parser.parsestr("\r\n".join(lines[1:]))
        for k in headers.keys():
            connect_response_headers[k.lower()] = headers.get(k, "")

        tls_summary = None
        tunnel_tls_ok = False
        if status_code == 200:
            context = ssl.create_default_context()
            with context.wrap_socket(sock, server_hostname=target_host) as tls_sock:
                cert = tls_sock.getpeercert()
                tls_summary = _cert_summary(cert)
                tunnel_tls_ok = True

    exit_ip = None
    exit_ip_error = None
    if check_exit_ip:
        try:
            exit_ip = _proxy_exit_ip_via_http(proxy_host, proxy_port, timeout=timeout, url=exit_ip_url)
        except Exception as exc:  # noqa: BLE001
            exit_ip_error = str(exc)

    return {
        "kind": "https_proxy",
        "target": {"type": "proxy_endpoint", "value": f"{proxy_host}:{proxy_port}"},
        "status": "ok" if status_code == 200 and tunnel_tls_ok else "failed",
        "proxy": {
            "host": proxy_host,
            "port": proxy_port,
        },
        "connect_target": {
            "host": target_host,
            "port": target_port,
        },
        "connect": {
            "status_code": status_code,
            "reason": reason,
            "headers": connect_response_headers,
        },
        "tunnel_tls_ok": tunnel_tls_ok,
        "target_certificate": tls_summary,
        "exit_ip": exit_ip,
        "exit_ip_probe": {
            "enabled": check_exit_ip,
            "url": exit_ip_url,
            "error": exit_ip_error,
        },
        "checked_at": utc_now_iso(),
    }

