from __future__ import annotations

import base64
import csv
import ipaddress
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol


class AsnLookup(Protocol):
    source_name: str

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        ...


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CsvNetworkRecord:
    network: ipaddress._BaseNetwork
    asn_number: int
    asn_organization: str


@dataclass
class CsvAsnLookup:
    source_name: str
    records: List[CsvNetworkRecord]

    @classmethod
    def from_file(cls, csv_path: Path, source_name: str = "geolite2_csv") -> "CsvAsnLookup":
        records: List[CsvNetworkRecord] = []

        with csv_path.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            required = {
                "network",
                "autonomous_system_number",
                "autonomous_system_organization",
            }
            if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
                raise ValueError(
                    "CSV missing required columns: "
                    "network, autonomous_system_number, autonomous_system_organization"
                )

            for row in reader:
                network_raw = (row.get("network") or "").strip()
                asn_raw = (row.get("autonomous_system_number") or "").strip()
                org = (row.get("autonomous_system_organization") or "").strip()
                if not network_raw or not asn_raw:
                    continue

                try:
                    network = ipaddress.ip_network(network_raw, strict=False)
                    asn_number = int(asn_raw)
                except ValueError:
                    continue

                records.append(
                    CsvNetworkRecord(
                        network=network,
                        asn_number=asn_number,
                        asn_organization=org,
                    )
                )

        # longest prefix first for most-specific matching
        records.sort(key=lambda r: r.network.prefixlen, reverse=True)
        return cls(source_name=source_name, records=records)

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        ip_obj = ipaddress.ip_address(ip)
        for record in self.records:
            if ip_obj.version != record.network.version:
                continue
            if ip_obj in record.network:
                return {
                    "asn_number": record.asn_number,
                    "asn_organization": record.asn_organization,
                    "asn_source": self.source_name,
                    "asn_network": str(record.network),
                    "asn_matched_at": utc_now_iso(),
                }
        return None


@dataclass
class MmdbAsnLookup:
    source_name: str
    mmdb_path: Path

    @classmethod
    def from_file(cls, mmdb_path: Path, source_name: str = "geolite2_mmdb") -> "MmdbAsnLookup":
        return cls(source_name=source_name, mmdb_path=mmdb_path)

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        try:
            import maxminddb  # type: ignore
        except ModuleNotFoundError as exc:
            raise RuntimeError(
                "MMDB lookup requires dependency 'maxminddb'. "
                "Install with: pip install maxminddb"
            ) from exc

        with maxminddb.open_database(str(self.mmdb_path)) as reader:
            row = reader.get(ip)

        if not isinstance(row, dict):
            return None

        asn_number = row.get("autonomous_system_number")
        asn_org = row.get("autonomous_system_organization")
        if asn_number is None and not asn_org:
            return None

        return {
            "asn_number": asn_number,
            "asn_organization": asn_org,
            "asn_source": self.source_name,
            "asn_matched_at": utc_now_iso(),
        }


@dataclass
class MaxMindWebAsnLookup:
    source_name: str
    account_id: str
    license_key: str
    timeout_seconds: float = 10.0
    base_url: str = "https://geoip.maxmind.com"

    @classmethod
    def from_env(cls, source_name: str = "maxmind-web") -> "MaxMindWebAsnLookup":
        account_id = (os.getenv("MAXMIND_ACCOUNT_ID") or "").strip()
        license_key = (os.getenv("MAXMIND_LICENSE_KEY") or "").strip()

        if not account_id or not license_key:
            raise RuntimeError(
                "MaxMind Web ASN lookup requires env vars MAXMIND_ACCOUNT_ID and "
                "MAXMIND_LICENSE_KEY"
            )

        timeout_raw = (os.getenv("MAXMIND_TIMEOUT_SECONDS") or "").strip()
        timeout_seconds = 10.0
        if timeout_raw:
            try:
                timeout_seconds = float(timeout_raw)
            except ValueError as exc:
                raise RuntimeError("MAXMIND_TIMEOUT_SECONDS must be a number") from exc

        return cls(
            source_name=source_name,
            account_id=account_id,
            license_key=license_key,
            timeout_seconds=timeout_seconds,
        )

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        ipaddress.ip_address(ip)  # validate input

        url = f"{self.base_url}/geoip/v2.1/asn/{ip}"
        auth = base64.b64encode(f"{self.account_id}:{self.license_key}".encode("utf-8")).decode("ascii")
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "Authorization": f"Basic {auth}",
                "User-Agent": "proxy-asset-manager/0.3",
            },
            method="GET",
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            message = _extract_maxmind_error_message(body) or "request failed"
            raise RuntimeError(f"MaxMind ASN API error HTTP {exc.code}: {message}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"MaxMind ASN API request failed: {exc.reason}") from exc

        try:
            payload = json.loads(body)
        except json.JSONDecodeError as exc:
            raise RuntimeError("MaxMind ASN API returned invalid JSON") from exc

        if not isinstance(payload, dict):
            return None

        asn_number = payload.get("autonomous_system_number")
        asn_org = payload.get("autonomous_system_organization")
        if asn_number is None and not asn_org:
            return None

        result: Dict[str, Any] = {
            "asn_number": asn_number,
            "asn_organization": asn_org,
            "asn_source": self.source_name,
            "asn_matched_at": utc_now_iso(),
        }

        network = payload.get("network")
        if isinstance(network, str) and network:
            result["asn_network"] = network

        return result


@dataclass
class AsnLookupChain:
    lookups: List[AsnLookup]

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        for lookup in self.lookups:
            result = lookup.lookup(ip)
            if result:
                return result
        return None


def detect_source_kind(path: Path) -> str:
    ext = path.suffix.lower()
    if ext == ".csv":
        return "csv"
    if ext in {".mmdb", ".db"}:
        return "mmdb"
    raise ValueError(f"Unsupported ASN source file: {path}")


def build_lookup(kind: str, path: Path, source_name: str) -> AsnLookup:
    if kind == "csv":
        return CsvAsnLookup.from_file(path, source_name=source_name)
    if kind == "mmdb":
        return MmdbAsnLookup.from_file(path, source_name=source_name)
    raise ValueError(f"Unsupported ASN source kind: {kind}")


def preview_csv(path: Path) -> Dict[str, Any]:
    lookup = CsvAsnLookup.from_file(path)
    return {
        "kind": "csv",
        "path": str(path),
        "records": len(lookup.records),
    }


def preview_mmdb(path: Path) -> Dict[str, Any]:
    # Validate file exists and can be opened once when dependency is present.
    try:
        import maxminddb  # type: ignore

        with maxminddb.open_database(str(path)):
            pass
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "MMDB import requires dependency 'maxminddb'. Install with: pip install maxminddb"
        ) from exc

    return {
        "kind": "mmdb",
        "path": str(path),
    }


def _extract_maxmind_error_message(body: str) -> Optional[str]:
    if not body:
        return None
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return None

    if not isinstance(payload, dict):
        return None

    error = payload.get("error")
    if isinstance(error, str) and error:
        return error

    code = payload.get("code")
    if isinstance(code, str) and code:
        return code

    return None
