from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clamp_confidence(value: Any, *, fallback: float) -> float:
    try:
        score = float(value)
    except (TypeError, ValueError):
        score = fallback
    return max(min(score, 0.99), 0.05)


def _normalize_domain(value: Any) -> Optional[str]:
    text = str(value or "").strip().lower().rstrip(".")
    if not text:
        return None
    if text.startswith("*."):
        text = text[2:]
    if len(text) > 253:
        return None

    parts = text.split(".")
    if len(parts) < 2:
        return None
    for part in parts:
        if not part or len(part) > 63:
            return None
        if part.startswith("-") or part.endswith("-"):
            return None
        if not re.fullmatch(r"[a-z0-9-]+", part):
            return None
    return text


def _normalize_item(ip_text: str, value: Any) -> Optional[Dict[str, Any]]:
    if isinstance(value, str):
        domain = _normalize_domain(value)
        if not domain:
            return None
        return {
            "ip": ip_text,
            "domain": domain,
            "reason": None,
            "confidence": None,
            "evidence": {},
        }

    if isinstance(value, dict):
        domain = _normalize_domain(value.get("domain") or value.get("value"))
        if not domain:
            return None
        return {
            "ip": ip_text,
            "domain": domain,
            "reason": value.get("reason"),
            "confidence": value.get("confidence"),
            "evidence": value.get("evidence") if isinstance(value.get("evidence"), dict) else {},
        }

    return None


@dataclass
class LocalClueFilePreview:
    ip_count: int
    record_count: int


class LocalClueFileSource:
    """Passive-only enrichment source from local operator clues."""

    kind = "local_clue_file"
    passive_only = True

    def __init__(self, *, source_name: str, path: Path) -> None:
        self.source_name = source_name
        self.path = path.resolve()
        if not self.path.exists():
            raise FileNotFoundError(self.path)

    def preview(self) -> LocalClueFilePreview:
        rows = self._load_rows()
        ip_set = set()
        for row in rows:
            ip_text = str(row.get("ip") or "").strip()
            if ip_text:
                ip_set.add(ip_text)
        return LocalClueFilePreview(ip_count=len(ip_set), record_count=len(rows))

    def discover_ip(self, ip: str) -> List[Dict[str, Any]]:
        ipaddress.ip_address(ip)
        rows = self._load_rows()

        records: List[Dict[str, Any]] = []
        for row in rows:
            if str(row.get("ip") or "").strip() != ip:
                continue

            domain = _normalize_domain(row.get("domain"))
            if not domain:
                continue

            confidence = _clamp_confidence(row.get("confidence"), fallback=0.72)
            reason = str(row.get("reason") or "").strip() or f"被动线索导入命中 ip={ip} -> domain={domain}"

            records.append(
                {
                    "domain": domain,
                    "source": self.source_name,
                    "source_kind": "passive_enrichment_local_clue",
                    "reason": reason,
                    "confidence": confidence,
                    "evidence": row.get("evidence") if isinstance(row.get("evidence"), dict) else {},
                    "passive_only": True,
                }
            )

        dedup: Dict[tuple, Dict[str, Any]] = {}
        for item in records:
            key = (item.get("domain"), item.get("source_kind"), item.get("reason"))
            existing = dedup.get(key)
            if existing is None or float(item.get("confidence", 0)) > float(existing.get("confidence", 0)):
                dedup[key] = item

        return list(dedup.values())

    def _load_rows(self) -> List[Dict[str, Any]]:
        with self.path.open("r", encoding="utf-8") as f:
            payload = json.load(f)

        rows: List[Dict[str, Any]] = []

        if isinstance(payload, dict):
            ips = payload.get("ips")
            if isinstance(ips, dict):
                for ip_text, items in ips.items():
                    ip_s = str(ip_text).strip()
                    if not ip_s:
                        continue
                    if isinstance(items, list):
                        for x in items:
                            normalized = _normalize_item(ip_s, x)
                            if normalized:
                                rows.append(normalized)
                    elif isinstance(items, (str, dict)):
                        normalized = _normalize_item(ip_s, items)
                        if normalized:
                            rows.append(normalized)

            recs = payload.get("records")
            if isinstance(recs, list):
                for item in recs:
                    if not isinstance(item, dict):
                        continue
                    ip_text = str(item.get("ip") or "").strip()
                    domain = _normalize_domain(item.get("domain"))
                    if not ip_text or not domain:
                        continue
                    rows.append(
                        {
                            "ip": ip_text,
                            "domain": domain,
                            "reason": item.get("reason"),
                            "confidence": item.get("confidence"),
                            "evidence": item.get("evidence") if isinstance(item.get("evidence"), dict) else {},
                        }
                    )

        elif isinstance(payload, list):
            for item in payload:
                if not isinstance(item, dict):
                    continue
                ip_text = str(item.get("ip") or "").strip()
                domain = _normalize_domain(item.get("domain"))
                if not ip_text or not domain:
                    continue
                rows.append(
                    {
                        "ip": ip_text,
                        "domain": domain,
                        "reason": item.get("reason"),
                        "confidence": item.get("confidence"),
                        "evidence": item.get("evidence") if isinstance(item.get("evidence"), dict) else {},
                    }
                )

        valid_rows: List[Dict[str, Any]] = []
        for row in rows:
            ip_text = str(row.get("ip") or "").strip()
            domain = _normalize_domain(row.get("domain"))
            if not ip_text or not domain:
                continue
            try:
                ipaddress.ip_address(ip_text)
            except ValueError:
                continue
            valid_rows.append(
                {
                    "ip": ip_text,
                    "domain": domain,
                    "reason": row.get("reason"),
                    "confidence": row.get("confidence"),
                    "evidence": row.get("evidence") if isinstance(row.get("evidence"), dict) else {},
                }
            )

        return valid_rows


@dataclass
class CtLogPreview:
    provider: str


class CtLogCrtShSource:
    """Passive-only CT log source backed by public crt.sh JSON search."""

    kind = "ct_log"
    source_kind = "passive_enrichment_ct_log"
    passive_only = True

    def __init__(
        self,
        *,
        source_name: str,
        timeout_seconds: float = 10.0,
        max_results: int = 200,
        wildcard_query: bool = True,
    ) -> None:
        self.source_name = source_name
        self.timeout_seconds = max(2.0, float(timeout_seconds))
        self.max_results = max(1, min(int(max_results), 1000))
        self.wildcard_query = bool(wildcard_query)

    def preview(self) -> CtLogPreview:
        return CtLogPreview(provider="crt.sh")

    def discover_ip(self, ip: str, *, seed_domains: List[str]) -> List[Dict[str, Any]]:
        ipaddress.ip_address(ip)

        normalized_seeds = self._normalize_seed_domains(seed_domains)
        if not normalized_seeds:
            return []

        records: List[Dict[str, Any]] = []
        for seed in normalized_seeds:
            query_terms = [seed]
            if self.wildcard_query:
                query_terms.append(f"%.{seed}")

            for term in query_terms:
                for row in self._query_crtsh(term):
                    cert_domains = self._extract_cert_domains(row)
                    if not cert_domains:
                        continue

                    for domain in cert_domains:
                        confidence = self._score_confidence(domain=domain, seed=seed)
                        reason = f"CT log 命中（crt.sh，seed={seed}，query={term}）"
                        records.append(
                            {
                                "domain": domain,
                                "source": self.source_name,
                                "source_kind": self.source_kind,
                                "reason": reason,
                                "confidence": confidence,
                                "evidence": {
                                    "provider": "crt.sh",
                                    "seed_domain": seed,
                                    "query": term,
                                    "crtsh_id": row.get("id"),
                                    "entry_timestamp": row.get("entry_timestamp"),
                                    "not_before": row.get("not_before"),
                                    "not_after": row.get("not_after"),
                                    "issuer_name": row.get("issuer_name"),
                                    "common_name": row.get("common_name"),
                                },
                                "passive_only": True,
                            }
                        )

        dedup: Dict[tuple, Dict[str, Any]] = {}
        for item in records:
            key = (item.get("domain"), item.get("source_kind"), item.get("source"))
            existing = dedup.get(key)
            if existing is None or float(item.get("confidence") or 0) > float(existing.get("confidence") or 0):
                dedup[key] = item

        merged = list(dedup.values())
        merged.sort(key=lambda x: float(x.get("confidence") or 0), reverse=True)
        return merged[: self.max_results]

    def _query_crtsh(self, query: str) -> List[Dict[str, Any]]:
        url = f"https://crt.sh/?q={quote(query)}&output=json"
        req = Request(
            url,
            headers={
                "User-Agent": "proxy-asset-manager/0.16 (+passive-ct-log)",
                "Accept": "application/json",
            },
            method="GET",
        )
        try:
            with urlopen(req, timeout=self.timeout_seconds) as resp:  # noqa: S310
                payload = resp.read().decode("utf-8", errors="replace")
        except HTTPError:
            return []
        except URLError:
            return []
        except TimeoutError:
            return []

        if not payload.strip():
            return []

        try:
            data = json.loads(payload)
        except json.JSONDecodeError:
            return []

        if not isinstance(data, list):
            return []

        rows: List[Dict[str, Any]] = []
        for item in data:
            if isinstance(item, dict):
                rows.append(item)
        return rows

    def _extract_cert_domains(self, row: Dict[str, Any]) -> List[str]:
        domains: List[str] = []
        for field in ("name_value", "common_name"):
            value = row.get(field)
            if not isinstance(value, str):
                continue
            for part in value.splitlines():
                norm = _normalize_domain(part)
                if norm:
                    domains.append(norm)

        dedup: List[str] = []
        for d in domains:
            if d not in dedup:
                dedup.append(d)
        return dedup

    def _normalize_seed_domains(self, values: List[str]) -> List[str]:
        seeds: List[str] = []
        for value in values:
            norm = _normalize_domain(value)
            if norm and norm not in seeds:
                seeds.append(norm)
        return seeds[:20]

    def _score_confidence(self, *, domain: str, seed: str) -> float:
        base = 0.58
        if domain == seed:
            base += 0.14
        elif domain.endswith(f".{seed}"):
            base += 0.1
        if domain.count(".") >= 3:
            base -= 0.04
        return _clamp_confidence(base, fallback=0.58)


__all__ = [
    "CtLogCrtShSource",
    "CtLogPreview",
    "LocalClueFilePreview",
    "LocalClueFileSource",
]
