from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from fnmatch import fnmatch
from tempfile import NamedTemporaryFile
from typing import Any, Dict, List, Optional


def _extract_alt_names(cert: Dict[str, Any]) -> List[str]:
    san_entries = cert.get("subjectAltName", [])
    names = []
    for item in san_entries:
        if len(item) == 2 and item[0] == "DNS":
            names.append(item[1])
    return sorted(set(names))


def _extract_cn(cert: Dict[str, Any]) -> Optional[str]:
    subject = cert.get("subject", ())
    for rdn in subject:
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


def _days_until(expiry_str: str) -> Optional[int]:
    # format example: 'Jun 15 12:00:00 2026 GMT'
    try:
        expiry = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except Exception:
        return None
    delta = expiry - datetime.now(timezone.utc)
    return delta.days


def fetch_certificate(
    host: str,
    port: int = 443,
    server_hostname: Optional[str] = None,
    timeout: float = 8.0,
    *,
    verify: bool = True,
) -> Dict[str, Any]:
    server_name = server_hostname or host
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=server_name) as tls_sock:
            cert = tls_sock.getpeercert()
            if not cert:
                der_cert = tls_sock.getpeercert(binary_form=True)
                if der_cert:
                    pem_cert = ssl.DER_cert_to_PEM_cert(der_cert)
                    with NamedTemporaryFile("w+", suffix=".pem") as tmp:
                        tmp.write(pem_cert)
                        tmp.flush()
                        cert = ssl._ssl._test_decode_cert(tmp.name)

    cn = _extract_cn(cert)
    sans = _extract_alt_names(cert)
    not_after = cert.get("notAfter")
    days_left = _days_until(not_after) if isinstance(not_after, str) else None

    return {
        "host": host,
        "port": port,
        "sni": server_name,
        "subject_cn": cn,
        "san_dns": sans,
        "issuer": cert.get("issuer"),
        "not_before": cert.get("notBefore"),
        "not_after": not_after,
        "days_until_expiry": days_left,
        "raw_cert": cert,
    }


def _hostname_covered(domain: str, cert_info: Dict[str, Any]) -> bool:
    patterns = list(cert_info.get("san_dns", []))
    cn = cert_info.get("subject_cn")
    if cn and cn not in patterns:
        patterns.append(cn)

    d = domain.lower().strip()
    for p in patterns:
        pattern = p.lower().strip()
        if pattern == d:
            return True
        # wildcard support: *.example.com
        if pattern.startswith("*.") and fnmatch(d, pattern):
            return True
    return False


def validate_domain_tls(domain: str, port: int = 443) -> Dict[str, Any]:
    cert_info = fetch_certificate(host=domain, port=port, server_hostname=domain)
    covered = _hostname_covered(domain, cert_info)

    return {
        **cert_info,
        "target_domain": domain,
        "name_covered": covered,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def inspect_ip_certificate(ip: str, port: int = 443, sni: Optional[str] = None) -> Dict[str, Any]:
    cert_info = fetch_certificate(host=ip, port=port, server_hostname=sni or ip, verify=False)
    cert_info["target_ip"] = ip
    cert_info["checked_at"] = datetime.now(timezone.utc).isoformat()
    return cert_info
